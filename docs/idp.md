# IdP integration

## OIDC (implemented in v0.1)

Generic OIDC with discovery, authorization-code flow + PKCE, and RS256
ID-token verification against the provider JWKS. Configure one provider
and it is available under the names `generic`, `entra`, `okta`, `google`
(the same provider object; per-provider client IDs are a v0.2 item).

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
admin); an OIDC login for an unprovisioned email is rejected with
`user_not_provisioned`. IdP group → role mapping is v0.2; roles are
assigned at provisioning in v0.1.

## SCIM (NOT implemented in v0.1)

`GET/POST /scim/v2/Users` returns **501 `scim_not_implemented`** — an
honest stub, not a fake implementation.

Design (v0.2): SCIM 2.0 Users/Groups endpoints, bearer-token auth,
provision/deprovision users into tenants/teams, map IdP groups to
platform roles, and cascade deprovisioning to grants via the revoke
path. Until then, provision users via a tenant admin (seeded demo users
are `admin@acme.example` / `user@acme.example` in local/dev mode).

## Dev login (testing only)

`POST /auth/dev-login {"email": "..."}` — enabled only when
`AIP_DEV_LOGIN=true` (default in local/dev mode). Disable it in any
shared deployment (`AIP_DEV_LOGIN=false`) and use OIDC.
