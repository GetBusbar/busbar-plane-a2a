# Agents over A2A

Busbar fronts your A2A agents and delegates to the ones you register, over all three of the specification's bindings — JSON-RPC, HTTP+JSON and gRPC. A caller authenticates against Busbar with an audience-bound token, sees only the agents its key grants it, submits work that becomes a durable task, and gets a task id back. The key, its grants, its budget, hooks and the audit trail apply to an agent task as they do to a model request.

This page is the operator's reference: what a deployment gets by turning it on, the configuration grammar and its refusals, how identity is established, the three bindings and their routes, the task lifecycle, push-notification delivery, what a tripped agent returns, and what the plane emits.

The agents plane is not code in this repository. It is the plane plugin built from GetBusbar/busbar-plane-a2a, which the host links and which can also be dropped in as a signed plugin. The plane maps the protocol; Busbar's core authenticates, routes, stores, meters and delivers.

Cross-references: [MCP](/docs/mcp/) (the sibling plane, one vocabulary) · [Circuit breaker](/docs/circuit-breaker/) · [Configuration](/docs/configuration/) · [Observability](/docs/observability/) · [Hooks](/docs/hooks/).

---

## What the plane is

The `agents:` section registers external A2A agents. Registering one turns on **two** directions, and they are gated separately.

**The receiving side** — Busbar *fronts* those agents. It serves its own agent card and the A2A operation surface on three bindings. A caller talks to Busbar; Busbar relays to the registered backend.

**The delegating side** — Busbar reaches each registered agent as a client, at that agent's own `url`, over the binding its verified card declares (see [Reaching an agent over the binding its card declares](#reaching-an-agent-over-the-binding-its-card-declares)), presenting busbar's own credential for it where one is configured.

### A deployment that registers no agent gains no route

An `agents:` section that registers no agent — absent, or carrying only its reserved section-level keys — states no route at all: no claim, no audience, no metadata document, and not busbar's public push callback. The plane's two trust verbs stay stated and answer every name `404`, because none is registered.

### And neither does a deployment with no `public_url:`

The receiving side additionally needs a top-level **`public_url:`**. Without a readable one the plane claims nothing: a plane with no public base has no audience a token could name and no metadata document to point a refused caller at. An operator may configure `agents:` for the delegating direction alone; refusing to boot would make the receiving side's requirement the whole plane's.

Concretely, with `agents:` but no `public_url:` you get none of `/a2a`, `/a2a/`, `/a2a/agents/{agent_id}`, the HTTP+JSON routes, `/lf.a2a.v1.A2AService/*`, `/.well-known/agent-card.json` or `/.well-known/oauth-protected-resource/a2a`.

Busbar's own push callback has one further condition: Busbar registers its callback with a backend only when `public_url` is `https`. A task token in cleartext is refused, with no knob.

---

## Connecting a billing agent

With an enabled `providers.billing` entry declaring `protocol: a2a` and the billing service URL, this configuration registers that service by name. The example uses discovery without a pin. For a production partner, configure its verified identity pin and approve the card before delegating.

```yaml
agents:
  agents:
    billing-help:
      provider: billing
      pin: unpinned
```

A caller needs a grant for the agent. The agents plane maps A2A message parts through its own intermediate representation when translating supported bindings.

### Caller dialects: A2A and AG-UI

Each registered agent speaks one protocol: `a2a` or `ag-ui`. An A2A agent is reached on the A2A routes. An AG-UI agent is reached only from a browser, on the two browser routes in [Browser callers addressing an agent](#browser-callers-addressing-an-agent). Busbar does not translate between the two: it never speaks A2A to an AG-UI agent, and never serves an A2A agent on a browser route.

An inline registration that states no protocol is an A2A agent: `a2a` is the default. A named registration takes the `protocol` of its provider, so a `providers:` entry declaring `protocol: ag-ui` registers an AG-UI agent and one declaring `protocol: a2a` registers an A2A agent. Any other word is refused at load, naming the agent.

An AG-UI agent publishes no card, so nothing is fetched, verified or sighted for it. Its trust comes from two things the operator writes:

- **A pinned connection.** Its `pin` must be `cert_spki`, with the key pin on the provider (`tls.pin_spki`), or `mtls`. `jws_issuer_key` (there is no card to sign) and `unpinned` are refused at load.
- **An approval in config.** Approve the agent under `trust.agents.<name>.items`, with the item `run`. `POST /api/v1/admin/agents/{name}/connect` and `/approve` do not apply: there is nothing to sight.

```yaml
providers:
  helper-agui:
    protocol: ag-ui
    url: https://helper.vendor.example/agent
    tls: { pin_spki: ["sha256:<64 lowercase hex>"] }
    auth: helper-outbound

agents:
  agents:
    helper:
      provider: helper-agui
      pin: cert_spki
      browser_origins: ["https://app.example"]

trust:
  agents:
    helper:
      items:
        run: "sha256:<64 lowercase hex>"
```

Core checks the pin when it dials, before any request byte is sent, and checks the approval on every call. An AG-UI agent that is not approved is refused by core and is never dialled.

An AG-UI agent named on an A2A route (JSON-RPC, HTTP+JSON, gRPC or its card) is refused with HTTP 400 and the message ``agent `<name>` speaks ag-ui; call /a2a/ag-ui/<name>``, audited as rejected. The refusal comes only after the caller's grant is checked, so a caller without the grant gets the same grant refusal as for any agent and learns nothing about the protocol. It is never dialled as A2A. The operator's `connect` reports that the agent has no card.

## Configuration

### Agent registration

The plane declares the host configuration section `agents`. Put instance hooks, optional push trust, and the inner `agents` registration map in this section. The plugin's standalone authored schema uses the alias `a2a` for the same bag. Configure `public_url` on the host. Core resolves outbound connection fields before loading the plane.

```yaml
public_url: https://gateway.example.com
agents:
  hooks: [pii-guard]
  agents:
    planner:
      url: https://planner.vendor.example/a2a
      pin: cert_spki
      tls:
        pin_spki: ["sha256:…"]  # supply the actual certificate public-key pin
      auth: planner-outbound
      reverify_ttl: 5s
      recovery_backoff: 15m
      hooks: [planner-audit]
```

| Registration field | Meaning |
|---|---|
| `pin` | Required mechanism string. Supported values are `cert_spki`, `mtls`, `jws_issuer_key` and `unpinned`. For a signing root, the host trust book holds the approved key. |
| `url` or `provider` | Supply the inline endpoint URL or the name of a connection in the host's provider library. |
| `tls` | Inline TLS settings. `tls.client_identity` is a single secret reference whose value contains the certificate chain and private key together. For example, `{module: file, settings: {path: /run/secrets/client.pem}}`. |
| `auth`, `upstream_credentials` | Core owns the outbound credential binding and mode. A named `auth` instance can supply the registration's credential. |
| `allow_private`, `insecure_transport`, `resource` | Optional inline host connection policy. Core validates the endpoint, the transport acceptance and its reason, and the resource label. |
| `reverify_ttl`, `recovery_backoff`, `hooks` | Trust cadence and hooks for this registration. |

#### Registering an agent

A registration states where the agent is in one of two forms. Both are judged by core's one connection resolver, and the plane's own bag holds the same thing either way: this plane's keys, never a url, `auth` or `tls`.

The library form names an entry of the top-level `providers:` library. The entry belongs to this plane when its `protocol` is `a2a` or `ag-ui`, the two words this plane declares. It carries the connection (`url`, `tls`, `auth`, `upstream_credentials`, `allow_private`, `insecure_transport`); core refuses a reference to an entry whose protocol is another plane's, naming the entry, its protocol and both blocks. An `a2a` entry says only that the endpoint is an A2A agent: which of the three bindings is used is negotiated from the agent's card. An `ag-ui` entry registers an AG-UI agent; see [Caller dialects: A2A and AG-UI](#caller-dialects-a2a-and-ag-ui).

```yaml
providers:
  planner-a2a:
    protocol: a2a
    url: https://planner.vendor.example/a2a
    auth: planner-outbound

agents:
  agents:
    planner:
      provider: planner-a2a
      pin: jws_issuer_key
      reverify_ttl: 5s
      hooks: [planner-audit]
```

The inline form writes the same connection keys in the registration, as the example above shows. A registration naming `provider:` may not restate the entry's `protocol`, credential or style keys.

`pin`, the cadence (`reverify_ttl`, `recovery_backoff`) and `hooks` stay on the registration: they say what this deployment trusts and when it looks again, not how to reach the agent. `url`, `tls`, `auth`, `upstream_credentials`, `allow_private` and `insecure_transport` are the connection's, whichever form carries them.

### Registration validation

Core checks the endpoint and TLS configuration, resolves outbound credentials and validates provider references before the plane opens. A registration requires a supported pin mechanism string. A provider reference cannot be combined with inline connection fields. Unknown registration fields such as `protocol_version` or `egress_scopes` are refused. The plane accepts only its declared settings after core resolves the connection.


### Auth is core's, as on every plane

The plane carries no auth policy of its own. A caller is admitted by the same `auth.chain`, role bindings and budgets as on every other plane: with a credentialed chain, an audience on a Busbar-minted token plus that key's `agent` grants; with `auth: { chain: [anonymous] }`, the principal `anonymous`, narrowed by `role_bindings.anonymous` exactly as on the models plane (each role names a scope, here `allowed_agents`; admin scopes and verbs are refused) and billed to that binding. An empty `auth.chain` is refused for every plane alike.

**Anonymous tasks are reached by their id alone.** The anonymous principal is one subject every credential-less caller shares, so its task records are never keyed by it: the plane states the task id to core as the session's handle, and core derives the caller scope from that id alone. A task one anonymous caller created is reached only by presenting its id; a foreign or guessed id finds no record (`TaskNotFound`), and nothing lists tasks across anonymous callers (an anonymous `ListTasks` is empty). The id is Busbar's own, 16 bytes of the host's randomness (see [Task ids](#task-ids)), never the agent's, so its unguessability does not depend on which ids the agent issues, and the agent's own id for the task never reaches the caller.

### Upstream selection

Core owns pool configuration. The A2A plane binds each relayed request to one registered agent and declines any upstream candidate with a different name. See [Resolving an agent](#resolving-an-agent-at-the-plane-endpoint).

---

## The three bindings, and what is mounted

The A2A specification models three bindings as three interfaces of **one** agent, and Busbar mounts them that way. The plane declares `a2a` as its upstream protocol and selects the binding for each agent from its verified card.

| Route | Method | Auth | What it is |
|---|---|---|---|
| `/.well-known/oauth-protected-resource/a2a` | GET | **none** | RFC 9728 metadata. |
| `/.well-known/agent-card.json` | GET | **none** | Busbar's own agent card. |
| `/a2a` and `/a2a/` | POST | chain | The root JSON-RPC endpoint. See [Resolving an agent](#resolving-an-agent-at-the-plane-endpoint). |
| `/a2a/agents/{agent_id}` | GET | chain | One fronted agent's rewritten card. |
| `/a2a/agents/{agent_id}/.well-known/agent-card.json` | GET | chain | The same card at the protocol's well-known path under the agent's endpoint. |
| `/a2a/agents/{agent_id}` (and `/a2a/agents/{agent_id}/`) | POST | chain | The JSON-RPC binding, addressed to one agent. |
| `/a2a/message:send`, `/a2a/message:stream`, `/a2a/tasks`, `/a2a/tasks/{id}` (GET, and POST for the colon verbs), `/a2a/tasks/{id}/pushNotificationConfigs[/{config_id}]`, `/a2a/extendedAgentCard` | per row | chain | The HTTP+JSON binding (A2A 1.0 §11.3), also under `/a2a/agents/{agent_id}`. A2A 0.3.0's spelling of each route (§3.2), under `/v1` (`/a2a/v1/message:send`, `/a2a/agents/{agent_id}/v1/tasks/{id}`, ...; its authenticated card `/v1/card`), is the same operation in 0.3. |
| `/a2a/push` | POST | **none** (own token) | Busbar's own push-notification callback. See [Push notifications](#push-notifications). |
| `/lf.a2a.v1.A2AService/{method}` | POST | chain | The gRPC binding. |

The plane declares the push callback as a public data route. The backend authenticates with its per-task callback token. The route table has one root JSON-RPC pattern and one parameterized agent JSON-RPC pattern. Both endpoints accept a trailing slash on POST.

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

Busbar answers `ListTasks` and the four push-config verbs from its own records. Busbar also answers `GetExtendedAgentCard` and its legacy equivalent with a local protocol error. It relays sends and task operations when they require an agent, with local replies such as a refusal to subscribe to a terminal task or a read of a finished task that never reached the agent.

### `ListTasks`

Busbar answers `ListTasks` locally. After resolving the agent and confirming it is registered, Busbar checks the caller's `agent:<id>` grant. If the grant is missing, JSON-RPC and HTTP+JSON return HTTP `403`. gRPC returns HTTP `200` with `PERMISSION_DENIED` (`grpc-status: 7`) in the trailers. Busbar denies the request before returning any filter error or reading task records. Busbar lists only the tasks in the caller's scope that belong to the resolved agent, under Busbar's task ids. The call uses no upstream request or response bytes.

- **What each task carries.** Each task is `{id, contextId, status: {state, timestamp}}`, the id Busbar's own (see [Task ids](#task-ids)). The binding rules below determine the protocol version used to represent the last state Busbar saw. For example, a working task uses `TASK_STATE_WORKING` in v1.0 and `working` in v0.3. When Busbar has seen no state, the response uses `TASK_STATE_UNSPECIFIED` in v1.0 and `unknown` in v0.3. `contextId` is the task's context as the agent named it (Busbar's id where the agent used its own task id), and `status.timestamp` is when Busbar last saw the state move (RFC 3339, UTC); either is omitted for a task whose record predates them. The answer has no history, status message or artifacts: Busbar keeps none, and a relayed `GetTask` returns the full task. An unreadable record fails the list with an internal error, while records without an agent task id are omitted. Both count toward the caller's task bound.
- **Paging.** Tasks are sorted by status timestamp, most recently moved first (A2A 3.1.4), the id breaking a tie; a task with no recorded time sorts last. `pageSize` is 1 to 100 (default 50); any other value is refused with `INVALID_PARAMS` (-32602). `nextPageToken` resumes after the last task of the page, and is empty on the last page; the token is opaque, names only a place in the caller's own list, and grants nothing. A malformed or unsupported cursor is refused with `INVALID_PARAMS`. The cursor is stateless and its contents do not authenticate who created it. On the HTTP+JSON line the parameters are the query of `GET /tasks`; on JSON-RPC and gRPC they are the request's `params`.
- **`totalSize`** is the number of matching tasks when that page was read. The count can fall between pages as terminal task records expire or are evicted under the [retention limit](#retention).
- **The bound.** If more than 256 tasks are held for this caller **across all agents**, the list is refused with `UNSUPPORTED_OPERATION` (-32004). Busbar refuses rather than answer with a truncated list. The count spans all agents because a task record's key does not name the agent.
- **Filters.** `status` is applied, in either version's spelling; `TASK_STATE_UNSPECIFIED` filters nothing, and a word that names no state is refused with `INVALID_PARAMS`. `historyLength` is satisfied, since no history is returned (one that is not a non-negative integer is refused as malformed). `contextId` keeps only the caller's tasks of that context (an empty one filters nothing; another caller's task is never listed whatever its context). On A2A 1.0, `tenant` keeps only the caller's tasks of that tenant (an absent or empty one filters nothing). `statusTimestampAfter` (RFC 3339; on the HTTP+JSON line percent-encode `:` and `+`) keeps only tasks whose status moved at or after it, and a task with no recorded time is not kept; a value that is not a timestamp is refused with `INVALID_PARAMS`. `includeArtifacts` must be a boolean, and is met either way: Busbar keeps no artifacts, so no task of the list carries an `artifacts` member (`GetTask` relays them). A filter is never silently ignored.
- **Anonymous callers.** An anonymous caller's task records are keyed by each task's id, never by a caller (see [Auth is core's](#auth-is-cores-as-on-every-plane)). A list names no task, so it has no caller scope: an anonymous caller's list is empty, and it is never the agent's list.
- **Audit.** Each refused `ListTasks` writes one rejected audit row (`a2a.list_tasks`) before the answer. Each answered list writes one applied row.

This list is not the agent's own list: see [the 1.6.0 upgrade notes](/docs/migration-1.6/#requests-and-callers).

For JSON-RPC, the method spelling determines the version regardless of the `A2A-Version` header. `ListTasks` selects 1.0 and `tasks/list` selects 0.3. For HTTP+JSON, the legacy `/v1/` route prefix after the mount or agent path always selects 0.3. On other HTTP+JSON routes, such as `GET /a2a/tasks`, the `A2A-Version` header takes precedence over the `a2a-version` query parameter. A missing or blank effective version and a 0.x version select 0.3, while a 1.x version selects 1.0.

On the gRPC line a request is a 1.0 request: Busbar serves `lf.a2a.v1`, A2A 1.0's service, only. A2A 0.3.0 did publish a gRPC binding of its own (package `a2a.v1`, other messages); Busbar does not translate it, and a gRPC call that names an `a2a-version` other than 1.x is refused `VersionNotSupported` (`-32009`, gRPC `UNIMPLEMENTED`, "A2A version 0.3 is not served on the gRPC binding"), audited `agent.call` rejected, with nothing asked of core or dialled. A gRPC call that names no version is a 1.0 call. The version metadata key is `a2a-version`.

### Reaching an agent over the binding its card declares

Busbar dials a registered agent at its configured `url`, always, and **speaks to it over the binding and version its verified card declares**, whatever binding and version the caller used. The caller is answered in its own binding and version.

- **What the card declares.** An A2A 1.0 card's `supportedInterfaces[]` (`protocolBinding`, `protocolVersion`), in the card's order. An A2A 0.3 card's `preferredTransport` (JSON-RPC when it names none, as 0.3.0 §5.6 says), then its `additionalInterfaces[].transport`, all at the card's `protocolVersion`. The address dialled is the operator's `url`, never one a card names, so a card cannot redirect a call to another host. Of an interface's URL only the path is read, and only for the interface chosen below: it is dialled on the operator's origin when it lies under the path of the operator's `url`, and is ignored otherwise.
- **Which card.** Only a card the trust book has just served is read for this: the card a call's look fetched, verified by the pin, sighted and served (or a sighting probe's), and while that verification is reused within `reverify_ttl`, the interfaces it declared. A card that fails verification serves nothing, as ever; nothing here relaxes a check.
- **Which leg.** The caller's own binding and version when the card declares it: the call is relayed as it came. A gRPC call is next served by a JSON-RPC 1.0 interface, the request it composes to (see the gRPC line above). Otherwise the agent's first declared interface that Busbar has a client for. Busbar has clients for JSON-RPC and HTTP+JSON at A2A 0.3 and 1.0, and for gRPC at A2A 1.0 (`lf.a2a.v1`). A2A 0.3.0's own gRPC binding (package `a2a.v1`) is another service; an interface declaring it is never chosen.
- **A card that declares no interface at all** (one from before interfaces were declared) is called on the caller's own binding and version, as it came.
- **A card whose every interface is one Busbar has no client for** is refused `502` with nothing sent for the call: "fronted agent `<name>` cannot be reached: its verified card declares no binding busbar has a client for", audited `agent.call` rejected.

What is mapped, both ways, is the A2A data model the two versions share: the request's params, the message (A2A 0.3 `kind`-tagged parts with `user`/`agent` roles, A2A 1.0 one-of parts with `ROLE_USER`/`ROLE_AGENT`), the task, its status and state (`working` and `TASK_STATE_WORKING` are one state), artifacts, the two update events (0.3's `final` is stated where an agent left it out), `blocking` and `returnImmediately`, and the A2A errors of §5.4. An agent's error is read by its code on JSON-RPC, by its `ErrorInfo.reason` on HTTP+JSON, and by its gRPC status alone on gRPC, where several errors share one status: `FAILED_PRECONDITION` is read as `TaskNotCancelable` and `UNIMPLEMENTED` as `UnsupportedOperation`, whatever `grpc-status-details-bin` says. Send and stream answers to an A2A 0.3 HTTP+JSON caller are wrapped under `task`, `message`, `statusUpdate` or `artifactUpdate`, as 0.3.0 §7.1 and §7.2 state them; a 0.3 HTTP+JSON agent may answer in the 0.3 JSON model or in `a2a.v1` ProtoJSON. A send, a push-config set or an answer to be mapped that repeats a member name is refused (`InvalidParams`, `InvalidAgentResponse`), since its two copies could be read differently. A member the target version does not carry is not sent. On HTTP+JSON the task is named in the route, as each version spells it; on gRPC the call is the `lf.a2a.v1` protobuf message over core's gRPC carrier, so a gRPC-only agent needs the `grpc` transport installed. The default build has no gRPC carrier: a call that would go to a `grpc-v10` agent is refused `503` (`UNAVAILABLE`), nothing dialled and nothing billed (see [Known limits in 1.6.0](#known-limits-in-160)). A call carries the `A2A-Version` of the leg it is sent on. Task ids are Busbar's on the caller's side and the agent's on the agent's side, exactly as on the caller's own leg ([Task ids](#task-ids)), and `a2a.request_bytes` and `a2a.response_bytes` are what the agent was sent and answered on its own leg.

### What Busbar publishes

Busbar's own card advertises every binding the plane serves at its mount — `JSONRPC`, `HTTP+JSON`, `GRPC` — and the gRPC entry's address is the authority of `public_url`. A *fronted agent's* rewritten card advertises **`JSONRPC` only**. The gateway also mounts agent-scoped HTTP+JSON operations under `/a2a/agents/{id}/{*rest}`. The card rewrite keeps only JSON-RPC interfaces and refuses cards that offer none. The rewrite collects the hosts of every declared endpoint, including bare gRPC authorities. It rewrites URLs on those hosts and refuses a card that still names one in a member name or text. When `public_url` is not `https`, a card that states `pushNotifications` says `false`, as Busbar then refuses every push verb. The exact published gateway URL may appear in prose even when the backend shares the gateway host. Fronted cards omit both versions’ extended-card capability because the gateway declines extended-card requests for fronted agents.

### Known limits in 1.6.0

- **A `grpc-v10` agent is refused `503` in the default build.** The build has no gRPC carrier, so an agent reached only over gRPC (A2A 1.0, `lf.a2a.v1`) answers every call with `503`, status `UNAVAILABLE`, from Busbar: nothing is dialled or billed, and no task is created. Register such an agent only on a deployment that installs the `grpc` transport.

### A gRPC-specific limit, stated

The gRPC binding transcodes requests and responses through the A2A Protobuf types. Decoding binary Protobuf and projecting data between bindings can drop fields the target data model does not carry. When Busbar parses JSON into a Protobuf message, the stricter ProtoJSON parser can reject unknown fields. A request that fails this conversion on the agent's gRPC leg is refused as `InvalidParams`. An answer that fails this conversion on the caller's gRPC leg returns `INTERNAL`. A number in `metadata` or a data part is a double there, so an integer past 2^53 arrives as the nearest one.

A Protobuf message may hold at most 150,000 length-delimited records (strings, messages, map entries) at all its levels together. A request over that is refused as `InvalidParams` before it is decoded, and an agent's answer as `InvalidAgentResponse`.

---

## Authentication and identity

### The audience

The agents plane's RFC 8707 resource indicator is **`<public_url>/a2a`**, derived rather than configured separately, so the audience a caller reads off the card and the one Busbar checks cannot be edited apart. The metadata document is at `<public_url>/.well-known/oauth-protected-resource/a2a`. Both `/a2a` and `/lf.a2a.v1.A2AService` are claimed for the plane, so the gRPC leg's tokens are audience-checked too. An opaque bearer (one with no readable claims) is refused, for the reason given in [the MCP guide](/docs/mcp/#what-busbar-issues-and-what-it-does-not).

### The scheme Busbar advertises

A fronted card advertises exactly one security scheme, **`busbarA2aInbound`**, on the `authorization` header with RFC 7235 scheme `Bearer`. Cards with a 1.0 `supportedInterfaces` list use `httpAuthSecurityScheme` and `securityRequirements`. Legacy 0.3 cards use `type: "http"`, `scheme: "Bearer"` and `security`. The rewrite replaces the backend’s schemes and requirements, and each skill inherits the gateway requirement. The credential kind an inbound caller presents is `a2a_inbound`.

### What Busbar signs, and what it does not

**Busbar signs no agent card in 1.6.0.** Busbar's own public card is unsigned. For a fronted agent, Busbar drops the vendor's `signatures` member during the rewrite and serves the rewritten document unsigned, as its RFC 8785 canonical JSON; no other signature replaces the vendor's. A caller authenticates the card it reads by the TLS of Busbar's address.

The plane asks the host to sign nothing: signing is not part of the plane interface in 1.6.0, so no plane can obtain a signature under a host key.

**There is no message-level signing of outbound requests.** The per-task push-callback token, which authenticates a backend calling *in*, is a random value, not a signature (see [Push notifications](#push-notifications)). A push notification Busbar delivers to a caller's webhook is unsigned: it carries only what the caller set in its push config.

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

**The extended card** is disabled. The gateway answers the A2A 1.0 operation locally with `UnsupportedOperation` and the legacy 0.3 operation with `ExtendedAgentCardNotConfigured`.

### Resolving an agent at the plane endpoint

Busbar takes the agent from `/a2a/agents/{id}` first, then from the `agent` query parameter. If both are omitted and exactly one agent is configured, Busbar uses that agent. Otherwise a fresh submission or `ListTasks` that names no agent goes to the one agent the caller's key is granted: Busbar asks core, in one answer, for the caller's `agent:<id>` grant on each registered agent, and when exactly one is held that agent is the call's target, decided once for the request. This is how a gRPC caller, whose path is fixed by the service, reaches its agent: a key granted `agent:<id>` alone needs no name. Busbar never chooses among several: a caller granted more than one agent, or none, that names no agent is refused `InvalidParams` (gRPC `INVALID_ARGUMENT`) and asked to use the agent path or `?agent=<id>`; the refusal names no agent. The same refusal answers when core's answer does not carry exactly one grant answer for each agent asked: a missing answer is never read as "not granted". An unnamed call asks about at most 256 registered agents, so that every ask fits the plane's one request answer and every grant answer fits core's one reply; a deployment registering more than 256 agents refuses a call that names no agent the same way, before asking core anything, and its callers name the agent. A call whose agent was named, or is the only one configured, asks core for that agent's `agent:<id>` grant alone, whatever else the caller holds, and is refused `403` without it. A send carrying only a `contextId` follows the fresh submission rules.

A request naming a task looks up the task in the caller's scope. The record supplies the agent, and any agent selected from the path, query or sole registration must agree with it. An absent record or agent mismatch returns `TaskNotFound`. Operations that need an upstream hop are subject to core's grant check for the held agent. Local task replies use the caller-scoped record.

### The error vocabulary

The table lists the error codes and their HTTP+JSON statuses. On JSON-RPC a protocol error is answered at HTTP `200`, whether Busbar or the agent refused, and the code is in the body: clients raise on any other status before they read it. To an A2A 0.3 streaming call that answer is one SSE event; to a 1.0 one it is a plain JSON document. Busbar's own refusals (below) keep their HTTP status. JSON-RPC places protocol details in `error.data`. HTTP+JSON uses a `google.rpc.Status` envelope with the HTTP code in `error.code`, a canonical status name in `error.status`, and details in `error.details`. Only the A2A-specific errors (`-32001` to `-32009`, the rows with a `reason` below) name a `google.rpc.ErrorInfo` there, with domain `a2a-protocol.org` and the protocol reason; a parse, invalid-request, method-not-found, invalid-params or internal error carries the status, the status word and the text and no `details`. Busbar's own refusals (a denied grant, no such agent, an open breaker, no route to an agent) are not A2A errors: on HTTP+JSON they are AIP-193 errors, the HTTP status in `error.code`, the status word and the text, and no `details` entry naming an `ErrorInfo` (an open breaker's refusal that ended a task carries only the task's `ResourceInfo`). gRPC returns its canonical status and structured details in trailers. An agent whose reply breaks off after the caller's stream began has answered badly, not been refused: the stream ends on one `InvalidAgentResponse` error event (on gRPC, its status trailers), which names its `ErrorInfo` in each binding.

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

A miss on a named-task lookup yields `TaskNotFound` before the request can be relayed. The status is HTTP `404` for HTTP+JSON, HTTP `200` with code `-32001` for JSON-RPC, and `NOT_FOUND` (5) for gRPC. The message is `task not found`. Another caller's task, a retired task, a task that never existed and an unreadable task record all yield the same refusal. A `CancelTask` of a task Busbar holds as terminal answers `TaskNotCancelable` from Busbar's own row. Busbar's own refusals of work it will not do for you are rendered as `UnsupportedOperation` with the reason in the message.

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

A fresh task's id is Busbar's own: **16 bytes from the host's random service, written as 22 characters of unpadded base64url** (RFC 4648 section 5). The id is opaque. A host whose randomness fails refuses the request `503` ("the task could not be recorded"). To continue an existing task with a send or stream, put the public task id returned by Busbar in `message.taskId`. A send or stream carrying a `contextId` without a `taskId` mints a fresh task id when accepted.

The agent's answer leaves under Busbar's identity: the far end's own task id is read from the task, update or standalone message. References to that task in the status message and history are written as Busbar's id, and an unmapped task reference in a nested message is omitted. A `contextId` equal to the far end's task id becomes Busbar's id too. A `referenceTaskIds` entry naming this task is translated; any other reference is dropped, in both directions, so neither side's ids cross. A JSON answer is held back until whole, a stream is rewritten one event at a time, and the JSON-RPC envelope's `id`, error objects and part content are left as the agent wrote them. A later request naming Busbar's id is sent on with the far end's id spliced in, every other byte as the caller wrote it.

The map from Busbar's task id to the far end's is **kept in the task's own record, in the caller's scope** (the agent that holds the task, the last state seen, the agent's id for it), so it survives a restart and the plane holds no map in memory. Every lookup goes through the caller's own scoped read, so an id only translates for a task that caller holds.

### Durability and chain verification

The host keeps a caller-scoped task record and its event chain. A named request reads the task on demand from the caller’s scope. If the returned task record cannot be decoded, the lookup is handled as a miss and the caller receives `TaskNotFound`. Push registrations live in the plane instance’s memory.

The administrative health read asks the host to verify event chains for up to 256 tasks held by the caller. Its response lists the first unverified entry for each affected task in `chain_breaks`, lists tasks with no usable chain state in `unread`, and sets `truncated` if the task list exceeded the bound. A reported break leaves the task record intact.

`break_at_tail` is true when the last entry at the observed chain head is the first entry the host could not verify. That entry may be missing or invalid. The host reports the break position without identifying its cause. The deprecated `missing_tail` field remains an alias for `break_at_tail`.

### Retention

The plane writes a terminal task record with a **300-second TTL** and the `LK_RETAIN` flag. Core enforces the plane's `D_RETAIN_MAX` of **4096** retained task records per instance across caller scopes. A retained write that exceeds the limit evicts the oldest retained records first. An expired or evicted task record is unavailable to lookups.

Live task records have no TTL and stay outside this limit. Event chains use separate durable records, and push registrations live in memory.

---

## Push notifications

A caller registers a push-notification config with the push-config verbs (`tasks/pushNotificationConfig/set` and `CreateTaskPushNotificationConfig`, `POST /tasks/{id}/pushNotificationConfigs`, and the gRPC method) on a task Busbar holds as live, that the caller created, and whose agent has named it; it expects a callback when its task moves. Busbar holds **one config per task**. A second set for the same task replaces the config and token while keeping the last state the instance observed for that registration. A config set inline on a message (`configuration.pushNotificationConfig`) is not taken: the message is refused with `PushNotificationNotSupported`, never relayed, and the caller sets the config once the task exists.

**What Busbar holds.** The set is handed to core as a **held push target**: the callback URL, Busbar's task id and the headers every delivery presents (the JSON content type and, if the caller gave one, its `authentication` credential as `Authorization`), stated once from the caller's own verified session. Core judges the URL, seals the headers, binds the target to the caller's verified subject, the plane instance and the task, and answers a reference (128 random bits); a second set for the task replaces the target and the old reference is dead. The plane keeps, in the instance's memory for the task's agent, the config's `id` and `url` (what a read verb answers), the A2A version it was registered under (which decides the notification's shape), the target's reference and the token's hash, from the set until the task ends, the config is deleted, or 24 hours pass (see below). The target lives in core **up to 24 hours after the set**, not until the task ends: a task that ends sends no delete (there is no verified caller then), so the target, its credential included, stays sealed in core until its time is up, and nothing can reach it, because the plane forgot its reference. A set whose target core never answers is refused (`503`) when the trust answer arrives first. **The plane holds the credential nowhere**: it is handed to core in the set and dropped. A read verb answers `id` and `url` only and never echoes the credential. The `url` is answered whole, to the caller whose task it is; it reaches no log line, audit row, metric or error text, where only its origin (scheme and host) is ever named. Because the plane's half is memory, **a restart or a reload forgets every config and refuses every earlier token**, and another replica holds its own: the caller sets the config again. The credential type has no `Display`, no `Clone` and a redacted `Debug`; it reaches no log line, error text, push record or agent, only the held target core seals. A target core refuses refuses the set (`503`) and nothing is held.

A config's `authentication` must name a `scheme` (an HTTP authentication scheme token such as `Bearer`), or `schemes[0]`; its `credentials` must be bytes an HTTP header can carry. A config `token` is refused with `UnsupportedOperation`: there is no header or body member a delivery would put it in. A config `id` is 1 to 128 letters, digits, `-`, `.`, `_` or `~`; without one the config's id is Busbar's task id.

**The callback floor.** A callback URL is judged when it is registered and again for every delivery, by the host's destination judge (the one check every outbound connection passes), with private reach refused whatever the deployment's private-address setting, and core's push queue judges every connection it opens once more. **The callback must be `https`**: any other scheme is refused by its scheme, before its host is judged, whatever the judge answers, and no setting relaxes it. A refused callback returns one of:

- a scheme other than **https** — "a callback carries task metadata off-box and must be https";
- a URL with no host, or one carrying a userinfo, is malformed;
- an alternate IPv4 encoding of the host is refused;
- a host that resolves to no addresses — "nothing was checked, so nothing is allowed";
- an internal or metadata address.

**Busbar's own callback at the agent.** Busbar does not hand the caller's URL or credential to the backend. When a set is taken, Busbar registers its own callback with the agent, `<public_url>/a2a/push`, under config id `busbar-<agent's task id>`, with the token in the config's own `token` member (never as an `authentication` credential), on the binding and version the agent's verified card declares (the caller's own when the card declares it), once the trust book serves the agent's card. The registration is best effort, never changes the caller's answer, and bills nothing. With a mounted HTTP `public_url`, the card declares `pushNotifications: false` and every push-config operation returns `PushNotificationNotSupported` before lookup or storage. A delete forgets the config and its token and deletes the held push target in core, so the agent's registration is inert; get and list are answered from Busbar's registration and never reach the agent.

**The callback token** has the form `<agent's task id>.<64 lower-case hex>`. The hex is a fresh 256-bit secret from the host's random service (a CSPRNG), drawn per registration. Nothing is signed: core is asked for no signature. The agent receives the token once, in its registration. The plane keeps only the secret's SHA-256 for the current registration, never the secret, and accepts a presented token only when the SHA-256 of its secret matches the hash held for the task the token names, compared in constant time; a token serves that one task and no other. If the random service fails, the set returns `503` and the existing registration remains active. At most **4096** configs are held per instance. At capacity, a set for a task without a held config returns `503` until a slot is available.

Once a caller-scoped lookup succeeds, a set reserves the agent task through the end of Busbar's callback registration with the agent. While the task is reserved, another set or delete for that task returns `503` and can be retried when the set finishes. Get and list continue to read the held config. A terminal state also prevents a pending set from installing a config after the task ends.

If the same agent assigns the same task id to two Busbar tasks, this instance accepts a config for only one of them. The other task's set returns `503` before Busbar contacts the agent. It can retry after any pending set finishes and the held config, if any, is deleted or its task reaches a terminal state.

**Busbar's callback endpoint** (`POST /a2a/push`) takes no Busbar key. The backend presents the token in A2A's own notification-token field, `X-A2A-Notification-Token: <token>`, the field the A2A push convention names for the config's `token`. `Authorization` is never read for it: core withholds that field from every plane, and no auth kind carries `X-A2A-Notification-Token`. Do not name `X-A2A-Notification-Token` in `records.labels`. In order, each step a refusal that costs nothing further:

| Condition | Answer |
|---|---|
| missing token, malformed token, or token that fails to match a held registration | `401` |
| the task's push-volume budget is spent: more than **60** pushes in its fixed **60-second** window | `429`, `Retry-After: 60` |
| the instance already tracks **4096** active task windows and this task needs a new one | `503`, `Retry-After: 60` |
| body over **64 KiB** | `413` |
| body not JSON | `400` |
| otherwise | `202` with an empty body |

Each instance measures the task's window with its monotonic clock. Replacing or deleting the config preserves the count until that window expires.

Every `401` carries the one sentence "this endpoint is addressed by the push token busbar registered with the agent", so existence is never revealed, and adds one to the plane's counter `push_callbacks_refused_total`, which has no labels. Neither the presented token, its secret, its SHA-256 nor the held hash appears in a refusal, a log line or a metric label. Refusals are `{"error":{"message":…}}`, not a JSON-RPC error body.

**The token lasts for the current registration.** A backend can report `working`, then `input-required`, then `completed` with the same token. A replacement config rotates the token. Busbar also forgets the token when the task reaches a terminal state or the config is deleted. **A registration lasts at most 24 hours after its set**, measured on the instance's monotonic clock, whatever the task does: a task that never reaches a terminal state, pushed to or idle, loses its config and its token then, and the token is refused `401` like any other. The expired config no longer counts toward the 4096 and is not answered by the read verbs. A caller whose task runs longer sets the config again, which starts a new 24 hours under a new token.

**What a push moves.** The reported state goes through the transition rule: a terminal state is left by nothing, a state is not re-entered, and nothing goes back to `submitted`. A push that reports no state this build can read, the state the task already holds, a move the rule refuses, or a task other than the token's is `202` and moves nothing, so the backend does not retry-loop. **Nothing from the pushed body reaches the caller's webhook**: the onward delivery is composed from Busbar's own task id and the state. A v0.3 notification uses the caller-visible context from registration. A replacement uses the task record's context when present, or keeps the context already held. If neither supplies a context, the notification uses the caller's task id.

**The onward delivery** is shaped by the version the config was registered under, always with Busbar's ids:

```json
{ "task": { "id": "…", "status": { "state": "TASK_STATE_COMPLETED", "timestamp": "2026-02-14T00:00:00Z" } } }
```

That is v1.0: a `StreamResponse` with the task under `"task"` and the ProtoJSON state token. A v0.3 config gets the `Task` object itself, `"kind": "task"` and the lower-case state word. `status.timestamp` is RFC 3339.

**Delivery.** A move the caller's callback still passes the judge for is stated once, as one core **held** `PUSH`: the target's reference and Busbar's task id, then the JSON notification, and nothing else (no URL, no method, no header: the callback endpoint is public, and core refuses a push with its own address there, `BUSBAR-7120`). Core resolves the reference in memory (an unknown, expired or another instance's reference, another task, a body over its cap or a reference over its delivery rate is refused) and delivers to the URL the caller set, as a POST with the headers it sealed (the caller's credential as `Authorization: <scheme> <credentials>`), under the subject that set it. A refused callback queues nothing; a move before core answered the target names nothing and is not delivered. The notification is not signed in 1.6.0: what authenticates it to the caller's webhook is the credential the caller set in its own push config, and nothing Busbar adds. Core's durable push queue delivers it through the connector's guarded fetch, which judges every connection again, follows no redirect, and counts a `2xx` as success; the plane opens no socket and never re-sends. A failed delivery is retried by core's push retry policy: **at most three attempts in all**, 250 ms then 500 ms apart with up to 20% jitter added, and only for a transport error, a `5xx` or a `429`; any other answer (a `4xx`, a redirect) or a refused destination ends the delivery at once. Delivery is best-effort: a failure never touches the task.

**Which certificates a delivery trusts.** Without `agents.push.ca`, a delivery verifies the webhook's certificate chain and name against the public roots. With it, every delivery of this plane instance trusts **only** that CA: the webhook's certificate must chain to it, and the public roots are not trusted beside it, so a publicly-trusted certificate that does not chain to the CA is refused. `agents.push` is a reserved section-level key beside `agents.hooks` and `agents.upstream_credentials`, holding exactly `ca:` (PEM text; any other key or shape is refused). Core reads the PEM where it reads every operator CA (the plane sees a handle only); the plane names it in each held push target a set states, and core keeps it with the target and every delivery for it. The destination guard judges the webhook the same way with or without it. Pinned delivery rides core's production push fetch, which is being built (PUSH-DELIVERY).

**Each delivery's outcome is counted.** Every held push names its target's reference and Busbar's own task id. Core counts each held push's delivery, failure, refusal and expiry, and audits failures and refusals rate-limited with counted repeats (never one row per delivery, never the callback URL or its credential); the target's set, replacement and delete each write one audit row. A held push's outcome is not handed back to the plane per delivery. Chaining it into the task's own provenance is not done in this build.

---

## What a tripped agent returns

The circuit breaker runs on every plane, and a registered A2A agent is a cell on the same breaker a model lane sits on. See [Circuit breaker](/docs/circuit-breaker/) for the state machine.

Core's breaker policy controls whether a transient failure below the trip threshold starts a cooldown and whether to honour an upstream's `Retry-After`. The A2A plane classifies upstream attempts and reports numeric `Retry-After` delays for rate-limit and overload responses.

A tripped agent answers **HTTP `503`** with a `Retry-After` and a JSON-RPC error. **A fresh submission the open breaker refused before the socket is opened and ended `rejected`, not `failed`**, and the refusal names its task id as a `google.rpc.ResourceInfo` in `error.data` (JSON-RPC) or `error.details` (HTTP+JSON, which names no `ErrorInfo` beside it) (`resourceType: "a2a.busbar/task"`, `about_task`). The task id rides there rather than as a `taskId` member of the error object, because JSON-RPC 2.0 §5 admits only `code`, `message` and `data`. `failed` means *we tried and it broke*; `rejected` means *we did not accept this work*, which is what a breaker refusing to start a call has done. The calling agent decides whether and when to retry.

**An addressed task is different.** A verb naming an existing task does not end it: that task exists at exactly one backend, and the row keeps its last-known state.

---

## Observability

The host counts requests in its shared plane request metric families. The A2A plane declares one push-specific counter, `push_callbacks_refused_total`: refusals (`401`) at its callback endpoint, with no labels. See [Observability](/docs/observability/) for request metrics and [Push notifications](#push-notifications) for the audit records of push delivery outcomes.

For incoming send and stream submissions, the plane reports `submitted_messages_total` and `submitted_parts_total` once on ingress. Each entry in the message’s parts array counts once, including a data part that contains its own JSON arrays. Request projections carry the numeric facts `message_count` and `part_count`. A hook rewrite updates those facts. Billing continues to use the existing usage classes. A session states its task id as the text fact `task_id`, a key the plane declares (`D_FACT_KEY`); core copies it nowhere.

**Diagnostics.** The plane emits three of its nineteen declared codes. Retired codes are reserved for interpreting older logs. The catalogue entries are in `docs/diagnostics.json`.

| Code | Slug |
|---|---|
| `BUSBAR-busbar-plane-agents-2030` (retired) | `a2a-task-chain-verify-failed` |
| `BUSBAR-busbar-plane-agents-7003` (retired) | `a2a-pool-not-interchangeable` |
| `BUSBAR-busbar-plane-agents-7013` (retired) | `a2a-outbound-cred-unleased` |
| `BUSBAR-busbar-plane-agents-7018` (retired) | `a2a-relayed-stream-refused` |
| `BUSBAR-busbar-plane-agents-7020` (retired) | `a2a-relayed-outcome-unrecorded` |
| `BUSBAR-busbar-plane-agents-7021` (retired) | `a2a-relayed-submission-failed` |
| `BUSBAR-busbar-plane-agents-7023` (retired) | `a2a-failure-unrecorded` |
| `BUSBAR-busbar-plane-agents-7024` (retired) | `a2a-task-rows-unreadable` |
| `BUSBAR-busbar-plane-agents-7025` (retired) | `a2a-task-state-unread` |
| `BUSBAR-busbar-plane-agents-7031` (retired) | `a2a-split-record-unread` |
| `BUSBAR-busbar-plane-agents-7032` (retired) | `a2a-split-record-stray-parts` |
| `BUSBAR-busbar-plane-agents-7040` (retired) | `a2a-backend-task-id-unheld` |
| `BUSBAR-busbar-plane-agents-7041` (retired) | `a2a-relay-endpoint-refused` |
| `BUSBAR-busbar-plane-agents-7042` (retired) | `a2a-trust-sighting-unrecorded` |
| `BUSBAR-busbar-plane-agents-7044` (retired) | `a2a-card-record-unread` |
| `BUSBAR-busbar-plane-agents-7045` | `a2a-hook-rewrite-not-applied` |
| `BUSBAR-busbar-plane-agents-7046` | `a2a-hook-rewrite-unreadable` |
| `BUSBAR-busbar-plane-agents-7050` | `a2a-push-check-unavailable` |
| `BUSBAR-busbar-plane-agents-7104` (retired) | `plane-sse-frame-not-utf8` |

---

## Governance

**Every admitted unit leaves an audit row**, action `agent.call`, resource `agent:<agent_id>`: `applied` when the unit was served (its hop left the plane, or the plane answered it), rejected when it was refused after its admission — a gate, a budget, a breaker, a hop that never left.

**Billing.** The plane declares and reports three usage classes. `a2a.request_bytes` counts bytes sent to an agent, and `a2a.response_bytes` counts bytes received from it. `tasks` counts the tasks the plane accepts: `1` once for a fresh task when the agent's answer first names it (a message continuing a task, an answer that names no task and a submission refused before it reached the agent count none). The kernel prices usage and records charges. Busbar returns the extended-card refusal before admitting an agent call. The kernel also manages audit records, breaker verdicts and outbound credentials.

**Hooks** attach as `agents.hooks:` ∪ `agents.<agent>.hooks:`. The plane's tail declares its hooks gated. Busbar runs an agent's rewrites first, then its gates, so a gate screens what would be sent to the agent, never the caller's original: the projected `{tool, arguments}` (the method as the target, `params` as the arguments), and the message parts for a gate granted `prompt`. A hook is lent the query of an HTTP+JSON request only when it has no body, so a request with a body is sent on without its query, apart from the `historyLength` of a `GetTask`. A veto is answered at the hook's own status. A hook that fails, or a rewrite the plane cannot apply to the message, follows that hook's `on_error`: `reject` refuses the call, any other lets it go on unchanged. A `prompt: rw` hook that names no `on_error` gets `reject`.

**The per-task provenance chain** is one hash chain per task, kept and verified by the host. Each event carries `ts`, `kind`, `context_id`, `principal`, `agent_id` and `state`, each length-prefixed so no byte can cross a field boundary unseen; the host frames the previous hash, the chain's scope and the sequence ahead of them. `request_id` is not chained. Event kinds include `task.submitted`, `task.delegated`, `task.artifact`, the state moves, and the three push kinds above. The caller-scoped health read reports breaks while keeping the task rows.

**Egress is gated by the caller's grant.** A hop reaches an agent only when the caller's key holds the `agent:<id>` grant for that agent; Busbar does not spend its own credential on behalf of a caller that is not itself authorised for the backend agent. `egress_scopes:` is refused, not read.

---

## Operator surfaces

| Operation | What it does |
|---|---|
| `POST /api/v1/admin/agents/{name}/connect` | The plane fetches and verifies the card and reports what was sighted. The report carries `agent`, `state`, `pin_mechanism`, `fingerprint`, `approvable`, `failure` and a `card` summary with `name`, `version`, `protocolVersion` and `url`. A failed verification reports `state: error`. |
| `POST /api/v1/admin/agents/{name}/approve` | Core accepts `{"fingerprint":"…"}` for the current sighting and records the approval in the trust book. A changed fingerprint gives `409 reviewed_digest_stale`. A registration with `pin: unpinned` has no approvable root. |

---

## Conformance

Busbar's A2A claims are checked by the official A2A TCK (the publisher's own conformance suite, pinned), driven from the plane's own repository, GetBusbar/busbar-plane-a2a, against a Busbar binary with the plane dropped in. The suite and its driver live and run there, in that repository's CI; this repository does not carry them.

The subject is booted on loopback rather than against a deployed URL, with a signing key generated by `busbar --generate-signing-key` and one audience-correct token: Busbar's A2A mount refuses any credential whose audience is not exactly `<public_url>/a2a`, and an opaque API key is refused outright, so there is no "just use an API key" path.

The suite covers delegation through the cases it drives. For fronted-agent card discovery and mounted bindings, see [What Busbar publishes](#what-busbar-publishes).

### Browser callers addressing an agent

A browser reaches an AG-UI agent on either of these POST routes. Both answer with a server-sent event (SSE) stream.

| Caller | Path | Request body | Response |
|---|---|---|---|
| AG-UI client | `/a2a/ag-ui/{agent_id}` | an AG-UI `RunAgentInput` | the agent's AG-UI events |
| Vercel AI SDK `useChat` | `/a2a/ui-message-stream/{agent_id}` | the `useChat` request (`id`, `messages`) | a UI message stream |

The agent must be registered with `protocol: ag-ui`, pinned and approved (see [Caller dialects: A2A and AG-UI](#caller-dialects-a2a-and-ag-ui)).

**Origins.** Set `browser_origins` on the agent registration to list exact origins, for example
`browser_origins: ["https://app.example"]`. An omitted or empty list admits only requests
without an Origin header. An unlisted origin, including localhost, or more than one Origin header
gets HTTP 403. An entry is compared as a browser spells its Origin: in lowercase and
without the scheme's default port, however it is written in the configuration. The plane adds no CORS headers itself: the preflight and the response's CORS headers come from a
`cors` responder on core's auth chain (see [Configuration: Browser origins and auth responders](/docs/configuration/#browser-origins-and-auth-responders)).
Core still authenticates the caller.

**The order of checks.** A browser call is checked in this order. The first check that fails answers, and nothing after it runs. Every refusal is a JSON error body, never an SSE stream.

| Step | Refusal | HTTP |
|---|---|---|
| 1. The path names a registered agent. | `no such agent` | 404 |
| 2. The Origin is one of the agent's `browser_origins`. | `origin is not allowed for this agent` | 403 |
| 3. The body is a valid `RunAgentInput` (AG-UI route) or a valid `useChat` request (`useChat` route). The thread and run ids (and on the `useChat` route the chat and message ids) are each 1 to 256 printable ASCII characters without spaces. | names what is wrong | 400 |
| 4. The caller holds the `agent:<agent_id>` grant. | core's grant refusal | 403 |
| 5. The agent speaks `ag-ui`. An A2A agent is refused here, naming `a2a`. | names the protocol | 400 |
| 6. Core verifies the destination: the approval under `trust.agents.<name>.items` and, at dial, the pinned connection. | core's trust refusal, audited `destination_unverified` | core's status |

Steps 1 to 4 run before the agent is contacted, and a caller without the grant learns nothing about the agent's protocol. A refusal at step 6 means the agent was never sent the request.

**The AG-UI route.** The agent's AG-UI events are relayed to the browser one at a time, each one checked before it is sent: the events must come in a valid order and carry the run's own thread and run ids, and each event is at most 512 KiB. An error text the agent sends in `RUN_ERROR` is replaced by a fixed message; the agent's own text never reaches the browser. If the agent fails before its first valid event, the browser gets a JSON error. Keep-alive comments are not events: they are held back until one arrives. After the first event, a failure ends the stream with a fixed `RUN_ERROR` event, unless the run's own end was already relayed.

**What request hooks see.** A gate or rewrite is lent the run's `messages` and, when they hold anything, its `context`, `state`, `forwardedProps`, `tools` and `resume` as the browser wrote them. A rewrite may replace any of these; it must state `messages`, and a member it leaves out stays as it was. A run is refused with HTTP 400 when it repeats a member name, or when it holds a message or content part of a kind Busbar does not know. When the body holds anything else the hook was not lent (an unknown member, for example), it is still sent, and the hook is told that the text is not complete (`PJ_TEXT_COMPLETE` is 0).

**The `useChat` route.** Busbar turns the `useChat` request into an AG-UI run: the request's `id` becomes the thread id, and Busbar picks a fresh run id. Only text parts are accepted; a message with any other part (a file, an image, a tool call) is refused with HTTP 400 and is not sent. The one exception is a `reasoning` part on an `assistant` message, which `useChat` sends back with the history: it is left out of the run. The answer is a UI message stream with the response header `x-vercel-ai-ui-message-stream: v1`. The agent's events are mapped as follows:

| AG-UI event | UI message stream part |
|---|---|
| `RUN_STARTED` | `start` |
| `TEXT_MESSAGE_START`, `TEXT_MESSAGE_CONTENT`, `TEXT_MESSAGE_END` | `text-start`, `text-delta`, `text-end` |
| `REASONING_*` | `reasoning-start`, `reasoning-delta`, `reasoning-end` |
| `RUN_FINISHED` | `finish`, then `data: [DONE]` |
| `RUN_ERROR` | `error` with the fixed text `agent run failed` |

Tool-call, state and other events are dropped from the browser's stream: they are not mapped. Output hooks judge each checked AG-UI event as the agent sent it, so they see at least what the browser receives.

**Billing.** A browser run is billed in the same usage classes as an A2A call: `a2a.request_bytes` for the bytes sent to the agent and `a2a.response_bytes` for the bytes received from it. Busbar reports the run's running totals as the stream moves, and each class is billed once per run, at its last total. An AG-UI run is not an A2A task, so it counts no `tasks` and keeps no task record. If the browser goes away mid-stream, Busbar closes the connection to the agent (AG-UI has no cancel call) and still bills the bytes the agent sent up to that point, also when the session ends without a clean close (an abort, a timeout or a shutdown). Core's session time limit still caps a long stream.
