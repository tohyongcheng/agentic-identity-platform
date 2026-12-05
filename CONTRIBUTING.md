# Contributing

## DCO — required on every commit

Every commit must include a `Signed-off-by` line:

```
Signed-off-by: Your Name <you@example.com>
```

Use `git commit -s` to add it. Commits without a sign-off will not be merged.

## Development

```sh
go vet ./...
go test ./...
gofmt -l .   # must be empty
```

Go 1.24+, stdlib only in v0.1 — do not add external dependencies without an RFC (see `GOVERNANCE.md`).

## Rules

- No secrets in the repo. No `.env`, keys, or credentials. `.gitignore` covers them; CI does not excuse a leak.
- No simulated evidence presented as real. Demo providers must be labelled `demo`. Stubs must return an honest error (e.g. SCIM 501), not a fake success.
- Every new API endpoint needs a test for its allow path and its deny path.
- Security-sensitive changes (vault, broker, gateway, auth) need a second reviewer.

## RFCs

Substantial changes go through the RFC process in `GOVERNANCE.md`: open a discussion, write the RFC, get maintainer approval before building.
