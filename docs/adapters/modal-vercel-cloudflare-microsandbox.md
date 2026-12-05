# Modal / Vercel / Cloudflare / Microsandbox adapters (v0.3)

Four more sandbox adapters, following the same honest pattern as
E2B/Daytona (v0.2) and Northflank (v0.1): without credentials
configured, every method returns a clear `not configured` error —
never a fake success. With credentials configured, `Create` records
the session and returns a sandbox reference; live sandbox creation
via the provider API is a documented next step, not yet called.

## Modal

- Runtime: gVisor-isolated sandbox per session.
- Egress: controlled by the sandbox's network configuration, not a
  proxy URL — `RouteEgress` returns `""`.
- Config: `MODAL_API_KEY` (optional `MODAL_API_URL`, default
  `https://api.modal.com`).
- Credential injection via the gateway is planned; currently the
  sandbox only ever sees a placeholder.

## Vercel Sandbox

- Runtime: Firecracker microVM per sandbox.
- Egress: host-level firewall (allow-all / deny-all / custom,
  runtime-updatable) — `RouteEgress` returns `""`.
- Config: `VERCEL_API_TOKEN` (optional `VERCEL_API_URL`, default
  `https://api.vercel.com`).
- Credential injection via Vercel transform rules is planned;
  currently placeholder only.

## Cloudflare Sandbox

- Runtime: isolated sandbox per session (Workers runtime).
- Egress: Cloudflare Workers outbound handlers add credentials —
  the sandbox never sees the token — plus an `allowedHosts` list.
  `RouteEgress` returns `""` (the Worker is the egress control,
  not a proxy URL).
- Config: `CLOUDFLARE_API_TOKEN` **and** `CLOUDFLARE_ACCOUNT_ID`
  (optional `CLOUDFLARE_API_URL`, default
  `https://api.cloudflare.com/client/v4`). Both are required;
  a token alone is not enough.

## Microsandbox

- Runtime: open-source, self-hostable sandbox with an
  E2B-compatible API. The only adapter in this set that can run
  entirely on the operator's own infrastructure — the best fit
  for the "self-hosted, no paid tier" principle.
- Egress: `MICROSANDBOX_EGRESS_PROXY_URL` when set (returned by
  `RouteEgress`); otherwise `""` (sandbox network rules).
- Config: `MICROSANDBOX_API_URL` (default `http://localhost:5555`),
  optional `MICROSANDBOX_API_KEY` for hosted instances.
- The adapter is "configured" when `MICROSANDBOX_API_URL` is set
  in the environment or an API key is present.

## What is NOT done yet (all four)

- No live API calls to Modal / Vercel / Cloudflare / Microsandbox
  are made in v0.3. `Create` returns a reference; it does not
  provision a real sandbox. Live provisioning + a conformance
  test against each provider's real API is a v0.4 item.
- Attestation is weak (provider sandbox metadata) for all four.
  Strong attestation (SPIFFE/SVID) is a v1.0 item.
- For each adapter, the bypass risk must be verified before
  production: that the sandbox cannot reach a disallowed host
  directly (direct IP, DNS, IPv6) around the egress control.
  That verification is recorded in each adapter's
  `CapabilityProfile.BypassRisk` and is part of the v0.4
  conformance work.
