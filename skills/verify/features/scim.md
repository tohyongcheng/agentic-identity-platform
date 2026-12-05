# SCIM 2.0 provisioning

## Sub-features

- `GET/POST /scim/v2/Users`, `GET/PUT/PATCH/DELETE
  /scim/v2/Users/{id}`, `GET/POST /scim/v2/Groups`,
  `GET /scim/v2/ServiceProviderConfig` (v0.3).
- Bearer-token auth (`AIP_SCIM_TOKEN` + `AIP_SCIM_TENANT_ID`).
- IdP group → role mapping; deprovisioning cascades revocation
  (a deprovisioned user can never exchange again); DELETE never
  hard-deletes.

## How to get to it (user POV)

An IdP provisions users into the platform over SCIM. An admin
sees provisioned users in the platform UI; when someone leaves,
the IdP deprovisions them and all their grants are revoked
immediately.

## Driving it with scripts/verify.sh

The harness starts the server with
`AIP_SCIM_TOKEN=verify-scim-token` and
`AIP_SCIM_TENANT_ID=tnt_demo`. Proves it works:
unauthenticated `GET /scim/v2/Users` → 401; with the bearer
token, create a user → 201, list contains them, `DELETE` →
204 (deprovisioned, record retained).

## Gotchas

- Without both `AIP_SCIM_TOKEN` and `AIP_SCIM_TENANT_ID` the
  endpoints return 503 (SCIM not configured) — that is the
  honest behaviour, not a harness failure, but the harness
  configures both, so 503 here would be a real failure.
- SCIM is missing bulk, wider filters and ETags (v0.4). Do not
  drive those; the map says what exists.
- Group names map to roles (`secops` → SecOps); the harness
  uses `[{"value":"secops"}]`.
