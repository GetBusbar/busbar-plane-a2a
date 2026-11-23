<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-plane-agents

First-party signed kind:plane plugin cdylib: the a2a plane, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `plane` | `a2a` | `busbar-plane-agents-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-plane-agents` is busbar's `kind: plane` plugin for the Agent2Agent (A2A) protocol, on the MIN-3 plugin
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
credential never reach the agent: core judges the URL (`JUDGE`, OPEN_WEB, resolve and refuse private), anything
but `https` is refused by scheme, and a refused verdict is answered in its own words. An allowed set is held for
the caller's live task; busbar registers its own callback, `<public_url>/a2a/push`, with the agent under a
per-task token the host signs (`SIGN`), and an event the agent pushes there is judged again and delivered to the
caller's webhook through core's push queue (`PUSH`), composed from busbar's own ids. Get, list and delete are
answered by busbar. An inline config on a message is not taken (PushNotificationNotSupported).

## Settings

```yaml
a2a:
  format: 2
  agents:
    vendor:
      url: https://agent.example.com/a2a      # core-owned
      pin: cert_spki                    # the bare mechanism word
      tls: { pin_spki: ["sha256:..."] }       # the pinned key is the connection's, not the agent's
      auth: { bearer: { secret: { env: VENDOR_KEY } } }
```

Canonical format 2 keeps registrations under `agents`. This image declares `/agents/*` to core.
A registration names a `providers:` library entry (`provider: <entry>`, protocol `a2a` or none) or writes the connection inline; `pin`, cadence and `hooks` stay on the registration, while `url`, `tls`, `auth`, `upstream_credentials`, `allow_private` and `insecure_transport` are the connection's.
Each authored registration carries its `url`, `tls`, `auth`, `upstream_credentials`, and optional boolean
`allow_private` (absent = false) alongside the plane's `pin` word, cadence and hooks. Core consumes its
fields before plane schema validation, check and open. No core `upstreams:` section is used.

For the native image whose alias is `a2a`, canonical authored configuration is:

```yaml
a2a:
  format: 2
  agents:
    vendor:
      url: https://agent.example.com/a2a
      pin: unpinned
      resource: agent-requests
```

The raw schema entry point is `#/$defs/user_configuration`; its `a2a` property is the native
settings bag, with registrations at `/agents/*` relative to that bag. `resource` is optional,
nullable core policy metadata, limited by canonical host validation to 128 UTF-8 bytes without
control characters. It does not reach the lifecycle parser. The first example is canonical: `pin` is the
bare mechanism word and an SPKI pin is the connection's `tls.pin_spki`. Older input, where `pin` is an
object, is converted on open.

`open` converts older input and always returns normalized CONFIG. Converted dial facts stay inside the
registration; no UPSTREAM fragment is emitted. TRUST_APPROVAL fragments for signing roots are unchanged.
A client identity is one secret reference containing the certificate chain and private key PEM;
separate certificate/key references refuse conversion with bundle guidance. Newer formats refuse R_VERSION.

## Errors

The numbers this plugin may raise are declared in `describe` and documented in `docs/diagnostics.json`.

## Not here yet

See the handoff for the exact list (gRPC binding, card serving and verification, push callbacks, the `connect`
admin verb, per-agent client-identity probing). Those need SDK pieces that are not on the pinned core yet.

Canonical TLS identity example: `tls: {client_identity: {module: file, settings: {path: /run/secrets/client.pem}}}`. The referenced file contains both certificate chain and private key PEM. Split-identity migration refusal leaves the authored source unchanged; combine the PEM material under operator custody and update the reference before retrying.
