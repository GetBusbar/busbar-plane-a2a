<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-plane-a2a

First-party signed kind:plane plugin cdylib: the a2a plane, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `plane` | `a2a` | `busbar-plane-a2a-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-plane-a2a` is busbar's `kind: plane` plugin for the Agent2Agent (A2A) protocol, on the MIN-3 plugin
interface. It fronts the external A2A agents an operator registers: callers reach each agent through busbar over
the protocol's JSON-RPC and HTTP+JSON bindings (both the v0.3 and v1.0 spellings), under `/agents/{agent}` and the
`/a2a` mount.

A plane maps one protocol and nothing else. It reports facts, wants and intents; core routes, authenticates,
stores, retries and delivers. So the plane names the agent a request is for (`FORWARD` + `W_UPSTREAM`), asks core
whether the caller holds `a2a_agent:<name>` (`ENTITLE`), records which agent created a task in the caller's own
scope (`STORE`) and finds it for `tasks/get`, `tasks/cancel`, a message continuing a task and a push-config
set (`LOOKUP`), encodes one upstream request per attempt, says what each attempt's answer was (`ATTEMPT`),
relays the answer, and reports request and response bytes (`USAGE`).

Two things are never relayed. An agent's own card (both card routes and the extended card) names the agent's
addresses, not busbar's, so it is refused (404, or ExtendedAgentCardNotConfigured). A push callback a client sets
(the set verb, or an inline `configuration.pushNotificationConfig`) is never forwarded, so the caller's URL and
credential never reach the agent: core judges the URL (`JUDGE`, OPEN_WEB, resolve and refuse private), a refused
verdict is answered in its own words, and an allowed one is PushNotificationNotSupported until busbar-side
delivery lands. The push-config get, list and delete verbs are PushNotificationNotSupported.

## Settings

```yaml
agents:
  vendor:
    url: https://agent.example.com/a2a      # becomes upstreams.vendor.url (core's)
    pin: { mechanism: cert_spki, key: "sha256:..." }
    upstream_credential: { secret: { env: VENDOR_KEY }, placement: bearer, lease_ttl_ms: 5000 }
```

`open` is the migration. An older `agents:` section converts on every load path to the canonical settings
(`format: 2`, member names and pin words) and the core config it held is handed back through `settled`:
`CORE_CFG(UPSTREAM)` (url, pin, client identity, `auth`) and `CORE_CFG(TRUST_APPROVAL)` (a `jws_issuer_key`
root). Settings newer than the plugin are refused `R_VERSION` (NEWER).

## Errors

The numbers this plugin may raise are declared in `describe` and documented in `docs/diagnostics.json`.

## Not here yet

See the handoff for the exact list (gRPC binding, card serving and verification, push callbacks, the `connect`
admin verb, per-agent client-identity probing). Those need SDK pieces that are not on the pinned core yet.
