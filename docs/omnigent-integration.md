# Integrating the Agentic Identity Platform with Omnigent sandboxes

> **Status: design + minimal slice built.** The design below is
> unchanged; the first slice is implemented on branch
> `integration-omnigent-slice` — see `docs/omnigent-slice.md` for
> what was built (`token-socket` Unix-socket source, Northflank
> deploy guide, GitHub end-to-end in-VM) and what is still untested
> (no live Northflank run, no live GitHub OAuth app, no live
> Omnigent session). Nothing pushed, nothing deployed live.
> Branch: `design-omnigent-integration` (design) /
> `integration-omnigent-slice` (slice). AIP main: `f8c553a` (v1.5.0).
> Omnigent checkout read: `~/workspace/omnigent`, HEAD `d969d67c8`
> (Yong's session-message rebase work — a recent main, not a release tag).
>
> Decisions fixed by Yong (6 Dec 2026): provider is **Northflank
> BYOC**; he builds his own container image; first credential is
> **GitHub** (GitLab second, same pattern).

## 0. What is verified, what is assumed

**Verified against code on this machine**

- Omnigent's sandbox credential model is the secretless credential
  proxy (`omnigent/inner/credential_proxy.py`,
  `designs/SANDBOX_CREDENTIAL_PROXY.md`, marked IMPLEMENTED). The
  trusted parent resolves the real secret; the sandbox holds at most a
  synthetic `oa_cred_*` placeholder; the parent-side L7 egress MITM
  proxy (`omnigent/inner/egress/proxy.py`, `controller.py`) swaps the
  placeholder — or injects on a bare request (swap-on-access) — for
  the real credential, bound to one host. Wrong-host placeholder
  replay is rejected with HTTP 403. This is the same shape as AIP's
  placeholder-only rule, and the two systems were clearly designed to
  compose.
- `credential_proxy` **requires** `egress_rules` and a hard-isolating
  backend (`linux_bwrap` or `darwin_seatbelt`) — the parser rejects it
  otherwise — because only those backends guarantee the MITM proxy is
  the only egress path. This is the **local** `os_env.sandbox` path
  (the agent host running on a machine Omnigent controls). It is not
  the remote managed-sandbox path.
- A `credential_proxy` source can be `{env: …}`, `{file: …}`,
  `{command: …}`, or **`{unix_socket: path}`** — a private HTTP broker
  socket serving a token at `GET /token` (parser, `omnigent/spec/parser.py`
  ~L1685; `_resolve_secret` in `credential_proxy.py`). A source may
  also set `refresh_interval_seconds`, re-resolving a `file` or
  `unix_socket` source on a schedule, never falling back to a stale
  token on failed refresh (`RefreshingSecretProvider`). AIP's 5-minute
  exchange tokens fit this refresh model exactly.
- Omnigent's remote managed sandboxes use the `SandboxLifecycle`
  launcher interface (`omnigent/onboarding/sandboxes/base.py`):
  `prepare()` → `provision()` → `start_host()` → wait for online
  registration. `start_host()` runs `omnigent host` in the sandbox
  under a server-minted per-launch token bound to one `host_id`, and
  installs deployment-supplied `host_config` (`~/.omnigent/config.yaml`
  content) into the sandbox **before** the host starts. Community
  providers are added via the `omnigent.sandbox_providers` entrypoint
  group and must live under the `omnigent.community.sandbox` namespace.
  Built-in providers include Modal, Daytona, E2B, Kubernetes,
  microsandbox, OpenShell — **there is no Northflank provider in this
  checkout** (grep over `omnigent/`, `docs/`, `designs/`, `deploy/`
  finds nothing).
- Omnigent's harness bridge servers (tool relay / MCP ingress) bind
  loopback by default, or `0.0.0.0` with `OMNIGENT_BRIDGE_BIND_HOST`,
  on ports 28700–28715 — relevant if any AIP component needs to be
  reachable from inside a sandbox (see §2.4).
- AIP side (verified in this repo at `f8c553a`): `POST /v1/exchange`
  (RFC 8693-style; fields `agent_id`, `session_id`, `grant_id`,
  `audience`, `requested_permission_set`, `act_chain`, `tool`,
  `arguments`, `approval_id`, `proof_token`; returns a 5-minute
  audience-bound token + a DPoP proof when configured), `POST
  /v1/mint` (per-session leases, ≤1h), `POST /v1/revoke` (cascading),
  `POST /v1/gateway/call` (single execution path shared by REST, MCP
  `POST /mcp`, and A2A `POST /a2a`: registry hash check → PDP →
  broker exchange → destination-bound gateway fetch → audit, with the
  token redacted from the response), `POST /v1/attest` and
  `/v1/attest/remote`, `POST /v1/sandbox/create` (drives an AIP
  adapter, returns `session_id`, `runtime_id`, `egress`, `profile`),
  `AIP_GATEWAY_KEY` / `X-AIP-Gateway-Key` strict auth on the
  credential-minting endpoints, and the adapter contract
  (`Create/Destroy/Attest/InjectPlaceholder/RouteEgress/Observe`).
  The `northflank` adapter exists but is a stub: without
  `NORTHFLANK_API_URL` + `NORTHFLANK_EGRESS_PROXY_URL` it fails
  honestly; with them it only records the session and returns the
  egress proxy URL. **No live Northflank API calls exist in AIP.**
- `POST /v1/agents` (agent registration) is **not on main** at the
  time of writing; it is in flight on branch `feature-register-agent`
  (uncommitted work in the main checkout when this doc was written).
  This design assumes it lands; §5 lists it as a prerequisite.

**Assumptions (unverified — need Yong to confirm)**

- A1. Yong's "own sandbox provider" is **Northflank BYOC**: his
  Omnigent sessions run in his own Northflank cluster/VPC, and he can
  deploy services there and/or install a CLI into the sandbox image.
  (Nothing in the Omnigent checkout names Northflank; the AIP
  northflank adapter and the earlier BYOC design discussion are the
  only evidence.)
- A2. The Omnigent **server** (control plane) runs somewhere Yong
  controls and can reach the AIP broker over his provider network —
  or the AIP broker can run next to it.
- A3. The sandbox image is built from a Dockerfile / image Yong
  controls, so a small binary or config can be baked in, and the
  provider can inject per-session env vars / files at launch.
- A4. Yong's provider gives each sandbox a stable per-session network
  identity (or at least a per-session token) that an attestor can
  check. If sandboxes are indistinguishable at the network layer,
  attestation degrades to "whoever holds the launch token" (see §2.5).

## 1. The one-sentence design

**AIP stays outside the sandbox. Omnigent's existing credential-proxy
machinery stays the injection point. AIP is the secret source behind
it.**

Concretely: for each Omnigent session, the trusted side (Omnigent
server, or a small AIP sidecar next to it) holds an AIP grant for that
session's agent; Omnigent's `credential_proxy` resolves each
credential from AIP — via a per-session Unix socket or a short-lived
`command:` mint — and its egress proxy injects the real token on the
way out. The agent inside the sandbox sees only `oa_cred_*`
placeholders (or nothing at all, for swap-on-access entries). For
tool calls that need policy, step-up, or non-HTTP transports, the
agent (or the Omnigent host) calls the AIP gateway
(`POST /v1/gateway/call`, or `/mcp` / `/a2a`) instead of the upstream
directly. Session end revokes the grant, which cascades through AIP
and invalidates every token the session ever held.

Nothing in this design puts the broker, the vault, a refresh token, or
`aipd`'s local-mode trust inside the sandbox. That is the whole point.

## 2. Deployment topologies

### (a) Broker as a sidecar next to the sandbox — NOT recommended as the broker

A per-sandbox AIP **gateway shim** (not the broker) can run as a
sidecar: a tiny process in the sandbox's network namespace that
speaks AIP's gateway protocol outward and serves the Omnigent
`unix_socket` credential source inward. But the **broker itself must
not** be a per-sandbox sidecar: the broker is the only component that
reads the vault, and a sidecar that shares the sandbox's fate (kill,
snapshot, compromise) cannot hold vault-reading credentials. A
per-sandbox sidecar also multiplies the vault's trust surface by the
number of sessions and makes revocation depend on killing the right
container at the right time.

Verdict: sidecar only for the *gateway/egress shim*, never for the
broker or vault. Even then, prefer (b) unless the provider cannot
route sandbox egress through a shared service.

### (b) Broker as a shared service the sandbox reaches over the provider network — RECOMMENDED

One AIP deployment (the existing `docker-compose.yml` shape: api +
Postgres, optionally Redis for the shared rate limiter, ClickStack
for OTEL) runs as a shared service inside Yong's Northflank cluster /
VPC, next to the Omnigent server. The Omnigent server (trusted side)
talks to it over the private network with `AIP_GATEWAY_KEY`. The
sandbox itself **never talks to the broker directly**: it talks to
Omnigent's egress proxy (local sandboxes) or to the AIP gateway
(remote sandboxes, §2.3), and the trusted side resolves credentials
from AIP on its behalf.

Why this wins:

- One broker, one vault connection, one audit chain — revocation is a
  single `POST /v1/revoke`, not a hunt across sidecars.
- The sandbox's network policy needs exactly one new allowance: the
  AIP gateway address (and only for the gateway, not the broker).
- It matches AIP's own architecture (one control plane, many data
  planes / BYOC) and Omnigent's managed-sandbox model (the server
  owns launch; the sandbox is untrusted).
- HA is the already-built path: Postgres-backed shared state,
  multi-replica api, replica-kill tested (v1.5).

Cost: the broker is a shared service, so a broker outage blocks
credential issuance for all sessions (fail-closed by design — no
cached long-lived tokens to fall back on). Mitigate with the HA
deployment and with short `refresh_interval_seconds` so a brief
outage only delays refresh, not active calls.

### (c) `aipd` laptop-mode inside the sandbox image — REJECTED

`aipd` (`server --mode=local`) is explicitly a **trusted-device**
mode: the laptop is a trusted device, the local vault key lives in the
OS keychain, audit syncs up to a team server. A sandbox is the
opposite of a trusted device — it is the untrusted party. Baking
`aipd` into the image would put vault-reading capability and a local
key inside the thing the sandbox is meant to contain, and any agent
that escapes the sandbox (or just reads the image layers) gets the
keys. Do not do this. The only AIP binary that belongs anywhere near
a sandbox is the `aip` CLI (§3), and only as a *client* of the shared
broker, never as a vault holder.

## 3. Exact wiring

### 3.1 The seam that already exists: `credential_proxy` + `unix_socket`

Omnigent's parent already knows how to ask a broker for a token and
refresh it. AIP needs to speak that protocol. Two options, in order
of preference:

**Option 1 — AIP serves the `GET /token` Unix-socket protocol (build
this).** A small AIP component (a new `aip-broker-socket` mode of the
server, or a 100-line sidecar that calls `POST /v1/exchange`) listens
on a per-session Unix socket and answers Omnigent's exact request:

```
GET /token HTTP/1.1
Host: localhost
Connection: close
```

with the current 5-minute token as the plain-text body. Omnigent's
`_resolve_secret` already enforces: socket must be a Unix socket,
5s deadline, ≤64 KiB body, no CR/LF in the token. The sidecar mints
via `POST /v1/exchange` (grant + audience bound to the entry's host),
caches until ~60s before expiry, and re-mints on demand — which is
exactly what `refresh_interval_seconds` (e.g. 240s) asks for. The
socket path is per-session (e.g.
`/run/aip/<session_id>/broker.sock`), owned by the trusted parent,
never visible inside the sandbox. Omnigent config per session:

```yaml
os_env:
  sandbox:
    type: linux_bwrap
    egress_rules:
      - "* api.github.com/**"
    credential_proxy:
      - type: https_bearer
        target: api.github.com/**
        source:
          unix_socket: /run/aip/<session_id>/broker.sock
          refresh_interval_seconds: 240
```

**Option 2 — `command:` source calling the `aip` CLI (no new code,
weaker).** `source: {command: "aip exchange --grant … --audience
api.github.com"}` runs in the trusted parent at helper start (and on
each refresh, via `RefreshingSecretProvider`). It works today with
zero AIP changes, but it shells out per refresh, needs the CLI's
session cookie / gateway key in the parent env, and gives Omnigent no
way to distinguish "token expired" from "grant revoked" beyond a
non-zero exit. Use it for the first end-to-end slice (§5); replace
with Option 1 before calling the integration production-ready.

### 3.2 How the agent calls the broker/gateway

The agent **never** calls `POST /v1/exchange` or `POST /v1/mint`
directly. Those endpoints require `X-AIP-Gateway-Key` (strict auth)
and are gateway-only. The agent's call paths are:

1. **Plain HTTPS tools (git, gh, curl, SDKs)** — no agent change at
   all. The tool issues its request with no credential or with the
   `oa_cred_*` placeholder; Omnigent's egress proxy injects/swaps the
   real token (§3.1). This covers the overwhelming majority of
   credential use and is the path to build first.
2. **Policy-gated tool calls (MCP/A2A/REST)** — the Omnigent host (or
   a harness helper) calls `POST /v1/gateway/call` (or `POST /mcp`
   `tools/call`, `POST /a2a` `message/send`) with
   `{grant_id, agent_id, session_id, audience, method, url, tool,
   placeholder, arguments, description, input_schema}`. AIP runs the
   shared execution path: registry description-hash check → PDP
   (allow / deny / step-up 202 with `approval_id`) → broker exchange
   → destination-bound fetch → redacted response. The caller retries
   with `approval_id` after a human approves. This is the path for
   high-impact tools (`email.send`, `delete`, `share`, …) and for any
   call where Omnigent wants AIP's per-call policy instead of a static
   egress allow-list.
3. **OAuth user delegations** — the user consents once in AIP (grant);
   the agent never sees the provider refresh token. Same two paths
   above; the broker resolves the provider token per call.

Auth for path 2 from inside the sandbox: the Omnigent host presents
its own session credential to the AIP gateway. The gateway must not
accept a bare bearer the agent could steal and replay — so the
in-sandbox caller authenticates with a **DPoP proof** bound to the
call (AIP already issues and verifies DPoP proofs, RFC 9449, Ed25519)
plus the per-session grant id. The proof key lives in the Omnigent
host process (trusted side of the sandbox boundary for local
sandboxes; for remote sandboxes, in the host process inside the
sandbox — see the residual-risk note in §2.5). This is build work:
today `gatewayAuthStrict` accepts either the gateway key or a session;
the integration needs a third auth mode, "DPoP-bound session proof
for a named grant/audience", and it must be added before path 2 is
exposed to remote sandboxes.

### 3.3 Egress rules + gateway without double-injection or bypass

The two injection points must never both fire on the same request:

| Traffic | Injection point | Rule |
|---|---|---|
| Agent HTTPS to an allow-listed host (local sandbox) | Omnigent egress proxy only | AIP gateway is **not** in the request path; the proxy swaps/injects from the AIP-sourced rewrite rule. |
| Agent tool call via AIP gateway | AIP gateway only | The gateway fetches upstream itself; the request never passes through Omnigent's egress proxy (gateway URL is the only egress allowance, and the gateway's own egress is its `CallChecked` destination binding). |
| Agent HTTPS to a host with **no** AIP grant | Neither — blocked | `egress_rules` default-deny; AIP PDP would also deny. Both layers must agree; a host in `egress_rules` without a grant is a fail-closed deny at exchange time, and a grant without an egress rule is unreachable. |

Bypass analysis (must be verified per provider before claiming
conformance — the northflank adapter profile already says this):

- **Local sandboxes:** `linux_bwrap --unshare-net` / `darwin_seatbelt`
  already guarantee the MITM proxy is the only egress path. AIP adds
  nothing here except the secret source.
- **Remote (Northflank BYOC) sandboxes:** Omnigent's local MITM proxy
  does **not** run. Egress control must come from the provider:
  Northflank egress proxy + cluster network policy (deny direct
  egress from the sandbox namespace except to the AIP gateway and the
  Omnigent server). The AIP gateway then becomes the *only* egress
  path for credentialed calls, and plain-HTTPS tools must either go
  through the gateway or through a provider egress proxy that AIP
  configures per session (the `northflank` adapter's `RouteEgress`
  returning `NORTHFLANK_EGRESS_PROXY_URL`). **Unverified:** whether
  Northflank's egress proxy can do per-destination header injection
  itself, or whether it is purely transport (AIP's doc assumes the
  latter: sandbox → PEP → Northflank egress → downstream). If it is
  purely transport, do not claim the provider proxy injects
  credentials — AIP's gateway does.
- **Double-injection guard:** the Omnigent proxy already forwards a
  real non-placeholder `Authorization` header untouched and suppresses
  injection. AIP's gateway must do the same for tokens it did not
  mint: if a request arriving at the gateway already carries an
  `Authorization` header that is not an `oa_cred_*` placeholder or an
  AIP-minted token, refuse it (fail closed) rather than attaching a
  second credential. This is a small build item in `internal/gateway`.

### 3.4 What runs where (trust boundaries)

| Component | Runs | Trust | Holds |
|---|---|---|---|
| AIP broker + vault + PDP + audit | Shared service in Yong's VPC/cluster (b) | Trusted | Refresh tokens, DEKs, master key |
| AIP gateway (PEP) | Same service, or a separate deployment in the VPC | Trusted | 5-min tokens in flight only |
| Omnigent server | Yong's deployment | Trusted | Launch tokens, session bindings |
| Omnigent egress proxy / host (local) | Parent process on the sandbox host | Trusted | Rewrite table (real secrets in memory), `oa_cred_*` minting |
| AIP Unix-socket sidecar (Option 1) | Next to the Omnigent server / parent | Trusted | Gateway key, per-session exchange cache |
| Omnigent host / agent (remote sandbox) | Inside the sandbox | **Untrusted** | Placeholders only; DPoP proof key for gateway calls (residual risk, §2.5) |
| Agent tools | Inside the sandbox | **Untrusted** | Nothing credential-shaped (swap-on-access) or `oa_cred_*` only |

### 3.5 Attestation: binding a sandbox session to its agent identity

AIP's agent identity is `spiffe://<tenant>/agents/<name>/session/<id>`.
Today AIP attests via SPIRE (X.509 SVIDs, `SpireAttestor` /
`SpireServerAttestor`) or a local dev attestor; `POST /v1/attest`
fails closed without one. For Omnigent, the natural evidence is the
thing Omnigent already mints: the **per-launch token bound to a
`host_id`** (`start_host(token, host_id, …)` — the token resolves
only for that id). The integration needs a new AIP attestor,
`OmnigentLaunchTokenAttestor`, that:

1. Accepts `(host_id, launch_token)` from the Omnigent server (never
   from the sandbox — the server is the trusted presenter).
2. Verifies the token against the Omnigent server (a new
   server endpoint or a shared HMAC — **unverified**: whether
   Omnigent exposes a token-verification API today; if not, this is
   Omnigent-side build work, or the attestor verifies an HMAC the
   server and AIP share at deploy time).
3. On success, issues the SPIFFE ID for that session's agent, with
   the `host_id` recorded as the session binding so revocation of the
   Omnigent session (reaper, archive, terminate) can revoke the AIP
   grant in the same step.

Until that attestor exists, attestation for Omnigent sessions is
**weak** (the northflank profile already says so: "cluster service
account; no microVM attestation unless configured"), and policy must
narrow grants for Omnigent sessions accordingly — short TTLs, narrow
audiences, no high-impact tools without step-up. Do not claim strong
attestation before the attestor is built and tested.

## 4. What the sandbox image needs

Minimal footprint — **no secrets baked into the image, ever**:

| Item | In the image? | Notes |
|---|---|---|
| `aip` CLI | Optional (only for Option 2, §3.1, and for debugging) | A client only. No vault material, no gateway key in the image; credentials arrive per-session at launch. If included, pin the release binary (signed, from the GitHub release) — do not build from source in the image. |
| `aipd` / broker / server binary | **No** | Rejected in §2(c). |
| AIP gateway URL | Yes, as config (env var) | e.g. `AIP_GATEWAY_URL=https://aip-gateway.internal:8080`. Reachable only over the provider private network. |
| AIP agent / grant ids | No — per-session at launch | Injected via `host_config` / provider env at `start_host` time, never in the image. |
| Placeholders (`oa_cred_*`) | No — per-session at launch | Minted by the Omnigent parent per session; the image contains only the env-var *names* (e.g. `GH_TOKEN` unset, or set by the parent). |
| Egress / CA config | Yes | The Omnigent MITM CA bundle path and proxy env (`HTTPS_PROXY` etc.) as Omnigent already sets them; plus the provider network policy allowing the AIP gateway. |
| SPIRE agent / workload API socket | Only if SPIRE attestation is used | For the strong-attestation path; otherwise omit. |

Per-session launch config (what the Omnigent server / provider
injects at `provision`/`start_host` time):

```yaml
# host_config additions (illustrative — exact keys TBD with the provider)
aip:
  gateway_url: https://aip-gateway.internal:8080
  agent_id: <aip-agent-id>          # from POST /v1/agents (in flight)
  grant_id: <aip-grant-id>          # user-consented grant for this session
  session_id: <omnigent-session-id> # == AIP session_id, one namespace
  broker_socket: /run/aip/<session_id>/broker.sock  # Option 1, local only
```

## 5. Session lifecycle (Omnigent events → AIP calls)

Mapped to Omnigent's launcher flow as far as it is verified; the
server-side session-event hooks (create / archive / terminate) are
**unverified** in this checkout — the exact Omnigent server code
paths that call `provision`/`terminate` were not traced for this
design, and the mapping below names the Omnigent step it assumes.

| # | Omnigent step | AIP action | Notes |
|---|---|---|---|
| 1 | Session created (server) | `POST /v1/agents` (register the session's agent, if not already registered) + grant lookup / creation for the user | Agent + grant must exist before launch; `feature-register-agent` is a prerequisite. |
| 2 | `prepare()` → `provision()` | `POST /v1/sandbox/create` `{adapter: "northflank", image}` → `session_id`, `egress` | AIP adapter is currently a stub (§0) — live Northflank provisioning is build work, not a config change. |
| 3 | `start_host(token, host_id, host_config)` | `POST /v1/attest` with the launch-token evidence → SPIFFE ID bound to `host_id` | Needs `OmnigentLaunchTokenAttestor` (§3.5); until then, weak attestation + narrowed grants. |
| 4 | Host online, agent starts | `credential_proxy` runtime prepared; per-session broker socket created (Option 1) or `command:` mint ready (Option 2) | Placeholders injected into the sandbox env only for gating clients (`gh`, Databricks-style). |
| 5 | Agent tool call (plain HTTPS) | Omnigent egress proxy injects/swaps from the AIP-sourced rewrite rule; AIP `POST /v1/exchange` mints the 5-min token behind it | No agent change. Refresh via `refresh_interval_seconds`. |
| 6 | Agent tool call (policy-gated) | Host calls `POST /v1/gateway/call` (or `/mcp`, `/a2a`); PDP allow/deny/step-up; 202 → human approves in AIP UI → retry with `approval_id` | DPoP-bound caller auth needed (§3.2). |
| 7 | Session archived / host stopped | AIP grant stays, but the session binding is suspended; resume re-attests (new `host_id` → new attestation) | Omnigent `stop_when_archived` / `resume()` exist; the AIP side of resume is build work. |
| 8 | Session terminated / reaped / host deleted | `POST /v1/revoke` `{kind: "session", id}` → cascading revoke (grant, tokens, leases) + SSF/CAEP signal; broker socket removed; audit event | **Must be wired into Omnigent's terminate/reaper path** — this is the step that makes "revoke on session end" real instead of aspirational. Verify the reaper calls it; a missed hook leaves live tokens after the sandbox is gone. |
| 9 | Audit | Every exchange, gateway call, approval, and revoke is in AIP's hash-chained audit log, verifiable per tenant | Join key: `session_id` shared between Omnigent and AIP. |

## 6. What to build first (minimal end-to-end slice) vs later

### First slice (one provider, one host, one credential)

> **Built** on branch `integration-omnigent-slice` — see
> `docs/omnigent-slice.md` for the full account. What changed
> relative to this plan: **Option 1 (Unix-socket source) was built
> first**, not Option 2 — `token-socket` (`cmd/token-socket`,
> `internal/tokensocket/`) serves `GET /token` by minting through
> `POST /v1/exchange`, so no `aip` CLI shell-out is in the trust
> path at all. The Northflank deploy guide is
> `deploy/northflank/README.md`. The first live proof (real `gh
> api` in a sandbox, real Northflank deploy, real GitHub OAuth app)
> is still to be run by Yong — see `docs/omnigent-slice.md` §5–§9.

1. `POST /v1/agents` lands on main (in flight — finish and merge
   it first; everything else keys off the agent id).
2. AIP shared broker deployed in Yong's Northflank VPC via the
   existing Compose chart (api + Postgres), with `AIP_GATEWAY_KEY`
   set and dev login off.
3. **Option 2 wiring (no new AIP code):** one Omnigent session
   (local `linux_bwrap` sandbox first, because the MITM proxy is
   proven there) with one `credential_proxy` entry —
   `https_bearer` for `api.github.com`, `source: {command: "aip
   exchange …"}` — and one `egress_rules` entry. Prove: agent runs
   `gh api` with no real token in the sandbox, upstream sees the real
   token, the sandbox env holds only the placeholder, and killing the
   session revokes the grant.
4. Manual revoke-on-terminate: a script/hook that calls
   `POST /v1/revoke` when the Omnigent session ends. Prove the next
   exchange is denied.

Exit criteria for the slice: the pstack verification harness gains an
Omnigent-slice check (real sandbox, real exchange, real revoke), and
the demo is recorded live — never simulated.

### Later (in order)

5. **Option 1** Unix-socket broker source (replaces the `command:`
   shell-out; removes the CLI from the trust path).
6. **Live Northflank adapter**: real workload create/destroy via the
   Northflank API, `RouteEgress` wired to the provider proxy, and the
   bypass verification the adapter profile demands (direct IP, DNS,
   IPv6) run against the real cluster and recorded.
7. **Remote-sandbox egress**: provider network policy + AIP gateway
   as the only credentialed egress path; prove the bypass cases.
8. **`OmnigentLaunchTokenAttestor`** (§3.5) + narrowed-grants
   removal once attestation is strong.
9. **DPoP-bound gateway caller auth** (§3.2) + the gateway
   double-injection guard (§3.3), then the MCP/A2A tool-call path
   for high-impact tools.
10. **Lifecycle hooks**: revoke wired into Omnigent terminate/reaper
    and archive/resume; audit join on `session_id` verified
    end-to-end.
11. **Community provider package** (`omnigent.community.sandbox`
    namespace, `omnigent.sandbox_providers` entrypoint) if Yong wants
    Northflank as a first-class `sandbox: provider:` choice in
    Omnigent server config — only after 6–7 prove the underlying
    mechanics.

### Blocked on Yong

- **B1.** Provider confirmation: is the target Northflank BYOC, and
  what does its network/egress actually enforce (can the sandbox
  reach only the AIP gateway + Omnigent server? does its egress
  proxy inject headers or only transport?).
- **B2.** Northflank API credentials / cluster access for the live
  adapter work (item 6). No keys have been created or shared.
- **B3.** Where the Omnigent server runs and whether AIP can be
  deployed next to it (or must be reached over the public internet —
  if so, mTLS + gateway key, and the design's private-network
  assumptions need revisiting).
- **B4.** Whether Omnigent exposes (or Yong will accept building) a
  launch-token verification hook for the attestor (§3.5), or whether
  weak attestation + narrowed grants is acceptable indefinitely.
- **B5.** Which credential goes first (GitHub is the natural one —
  `gh_basic` already exists in Omnigent) and which user grant it
  maps to.

## 7. Open questions for Yong

1. Is the target Northflank BYOC (assumption A1), or a different
   provider?
2. Where does the Omnigent server run, and can AIP live in the same
   VPC/cluster?
3. Local sandboxes first (`linux_bwrap`, proven MITM) or straight to
   remote Northflank sandboxes?
4. Is weak attestation + narrowed grants acceptable for the first
   slice, or is the launch-token attestor a prerequisite?
5. Which credential goes first — GitHub?
6. Do you want Northflank as a first-class Omnigent provider
   (community package), or is the AIP-adapter + server-config route
   enough?
7. Should the AIP gateway be the only egress path for credentialed
   calls in remote sandboxes, or should plain HTTPS tools keep going
   through the provider egress proxy with AIP only as the secret
   source?

## Appendix — sources read

- `~/workspace/omnigent/designs/SANDBOX_CREDENTIAL_PROXY.md`
- `~/workspace/omnigent/omnigent/inner/credential_proxy.py`
  (incl. `unix_socket` source, `RefreshingSecretProvider`)
- `~/workspace/omnigent/omnigent/inner/egress/controller.py`
  (`start_egress_proxy`), `proxy.py` (rewrite, per design doc)
- `~/workspace/omnigent/omnigent/inner/datamodel.py`
  (`env_passthrough`, `egress_rules`, credential-proxy spec types)
- `~/workspace/omnigent/omnigent/onboarding/sandboxes/base.py`
  (`SandboxLifecycle`, `start_host`, launch-token/`host_id` binding)
- `~/workspace/omnigent/docs/extending/sandbox_providers.md`
  (provider contract, entrypoint, `host_config`, bridge ports)
- `~/workspace/agentic-identity-platform/docs/architecture.md`,
  `docs/adapters/northflank.md`, `docs/deployment-compose.md`,
  `docs/configuration.md`
- `~/workspace/agentic-identity-platform/internal/adapters/adapters.go`
  (adapter contract, northflank stub), `internal/api/api.go`
  (route table, `Exchange`/`Mint`/`Revoke`/`GatewayCall`,
  `sandboxCreate`, `gatewayAuthStrict`), `internal/broker/broker.go`
  (`ExchangeRequest`), `internal/gateway/gateway.go`
- Spec v1.3 PDF
  (`workspace/goals/omnigent-localhost-browsing-for-northflank-sandbox/files/agentic-identity-security-architecture/agentic-identity-security-architecture-v1.3.pdf`)
  — the Omnigent/Northflank sections were text-searched after the
  first draft: §4A (Northflank egress as transport, thin PEP in the
  VPC, broker as credential source), §11 ("The Omnigent pattern" —
  broker as a `credential_proxy` source via Unix socket locally or an
  mTLS service in BYOC), and the deployment table (Northflank BYOC:
  cluster egress rules + gateway service in the cluster). This design
  agrees with the spec on all three points; the spec was not re-read
  in full.
