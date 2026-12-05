# IdP integration

## OIDC (implemented in v0.1)

Generic OIDC with discovery, authorization-code flow + PKCE, and RS256
ID-token verification against the provider JWKS. Configure one provider
and it is available under the names `generic`, `entra`, `okta`, `google`
(the same provider object).

For the *user OAuth* providers (GitHub/Google/Slack) used by the
credential broker — a separate flow from IdP login — see
`docs/oauth-providers.md`. That flow has per-provider client IDs
(added in v0.3).

```sh
AIP_OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0   # Entra
# or https://<domain>.okta.com  (Okta)
# or https://accounts.google.com (Google)
AIP_OIDC_CLIENT_ID=<id>
AIP_OIDC_CLIENT_SECRET=<secret>
AIP_OIDC_REDIRECT_URL=http://localhost:8080/auth/callback
```

Login: `GET /auth/login?provider=entra` → IdP → `GET /auth/callback`.
The user must already exist in the platform (provisioned by a tenant
admin, or by SCIM — see below); an OIDC login for an unprovisioned
email is rejected with `user_not_provisioned`. IdP group → role
mapping happens at provisioning: SCIM group names map to roles
(`tenant-admins` → Tenant Admin, `secops` → SecOps, `team-admins` →
Team Admin, `auditors` → Auditor, anything else → User).

## SCIM (implemented in v0.3)

Minimal SCIM 2.0 (RFC 7643/7644 subset), bearer-token auth:

```sh
AIP_SCIM_TOKEN=<long random bearer token — share with your IdP only>
AIP_SCIM_TENANT_ID=<tenant the IdP provisions into>
```

Endpoints (all under `/scim/v2/`):

| Endpoint | Methods | Notes |
|---|---|---|
| `Users` | GET (list, `filter=userName eq "email"` only), POST (create) | Group names map to roles; the first group creates/finds the Team. Groups accept `[{"value": "secops"}]` or `["secops"]`. |
| `Users/{id}` | GET, PUT (replace), PATCH, DELETE | `PATCH active=false` deprovisions. DELETE deprovisions — it never hard-deletes. |
| `Groups` | GET (list), POST (create) | Backed by Teams; members are users with that Team. |
| `ServiceProviderConfig` | GET | Honest: patch + filter supported; bulk, etag, sort unsupported. |

**Deprovisioning is the security-critical behaviour:** setting
`active=false` (or DELETE) marks the user deprovisioned *and*
cascades revocation of all their grants through the broker, so a
deprovisioned user can never exchange again — even with a live
grant. The user record is retained (for audit), with
`deprovisioned: true`.

Out of scope (honest): SCIM bulk, search filters beyond `userName`
equality and `active`, ETags / `If-Match`, enterprise extension
attributes, group nesting. Unsupported requests get a SCIM Error
response, not a fake success. Without `AIP_SCIM_TOKEN` +
`AIP_SCIM_TENANT_ID` set, SCIM endpoints return 503 (not
configured).

Until SCIM is wired to an IdP, provision users via a tenant admin
(seeded demo users are `admin@acme.example` / `user@acme.example`
in local/dev mode).

## Dev login (testing only)

`POST /auth/dev-login {"email": "..."}` — enabled only when
`AIP_DEV_LOGIN=true` (default in local/dev mode). Disable it in any
shared deployment (`AIP_DEV_LOGIN=false`) and use OIDC.
