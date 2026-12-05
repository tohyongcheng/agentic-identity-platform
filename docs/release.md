# Release engineering (v1.0)

## Versioning

Semantic versioning. The version lives in one place —
`internal/observability.Version` — and is reported by `/healthz`
and as the OTEL `service.version`. The Helm chart, `openapi.yaml`
and README carry the same version; keep them in sync (CI asserts
the OpenAPI version parses, but the cross-file match is a
release-checklist item, not automated yet).

Current: **1.0.0**.

## CHANGELOG

`CHANGELOG.md` at the repo root, Keep-a-Changelog style. Every
release adds a dated entry; unreleased work goes under
`## [Unreleased]`.

## Signed tags

Releases are tagged `vX.Y.Z` and the tag is signed:

```bash
git tag -s v1.0.0 -m "Agentic Identity Platform v1.0.0"
git push origin v1.0.0
```

Signing requires the maintainer's GPG key (see `MAINTAINERS`).
**No tag was created in this VM** — tags are only created as part
of a real release, pushed to GitHub, and the DCO sign-off
(`Signed-off-by`) on every commit is unchanged by tagging.

## SLSA provenance + SBOM

- CI runs `anchore/sbom-action` (SPDX JSON) on every push/PR and
  uploads `sbom.spdx.json` as an artifact. The SBOM step is
  best-effort in CI; the release checklist verifies the artifact
  exists for the tagged commit.
- SLSA provenance: the release process is the GitHub Actions
  workflow (`.github/workflows/ci.yml`) — a tagged build's
  provenance is the workflow run for that tag. A dedicated
  SLSA-provenance generator (e.g. `slsa-framework/slsa-github-generator`)
  is a post-1.0 hardening item, not yet wired; do not claim SLSA
  level 3 until it is.
- Container images are published to
  `ghcr.io/tohyongcheng/agentic-identity-platform:<version>`.
  Image signing with cosign/Sigstore is a post-1.0 item — the
  release checklist records it as TODO, not as done.

## Release checklist (v1.0)

1. `go test ./... -count=1 -race` green; `gofmt`/`go vet` clean.
2. Live Postgres conformance green (`DATABASE_URL` set, fresh DB).
3. `openapi.yaml` parses (CI does this) and version matches.
4. `CHANGELOG.md` entry dated.
5. `git tag -s vX.Y.Z`, push tag.
6. Verify the SBOM artifact exists for the tagged run.
7. Verify the published image digest matches the tag.
8. Smoke-test the deployed `/healthz` (and TLS, if enabled).
