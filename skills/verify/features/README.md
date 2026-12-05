# Feature map

One file per user-facing feature, from the user's point of view.
Each file answers: what it is, how a user reaches it, how the
harness drives it, and what observable end state proves it works.

| Feature | File | Harness check |
|---|---|---|
| Token exchange | `exchange.md` | exchange-200-demo-token, exchange-expires-300, exchange-wrong-audience-403, exchange-after-revoke-403 |
| Gateway proxy (inject + redact) | `gateway.md` | gateway-call-200, gateway-injected-upstream, gateway-response-has-placeholder, gateway-response-redacts-token, gateway-after-revoke-403 |
| Mint / revoke machine secrets | `mint-revoke.md` | mint-200-lease, revoke-grant-200 |
| SCIM 2.0 provisioning | `scim.md` | scim-unauthenticated-401, scim-create-user-201, scim-list-contains-user, scim-deprovision-204 |
| Audit + audit sync | `audit.md` | audit-has-exchange-and-gateway, audit-sync-status-200-not-configured, audit-sync-now-503-no-team-server |
| OTEL observability | `observability.md` | doctor-otel-stdout, otel-trace-id-header, otel-broker-exchange-span |
| Sandbox adapters | `adapters.md` | adapters-list-200, sandbox-northflank-not-configured-502 |
| Step-up approval (pending v0.4a) | `approvals.md` | step-up-high-impact-403 (placeholder — see file) |

Maintenance: when a feature changes, update its file first, then
the harness. A feature missing from this map is not verified.
