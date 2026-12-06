# Release engineering (v1.0)

## Versioning

Semantic versioning. The version lives in one place —
`internal/observability.Version` — and is reported by `/healthz`
and as the OTEL `service.version`. The Helm chart, `openapi.yaml`
and README carry the same version; keep them in sync (CI asserts
the OpenAPI version parses, but the cross-file match is a
release-checklist item, not automated yet).

Current: **1.5.0**.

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

## SLSA provenance + SBOM (v1.1)

- CI runs `anchore/sbom-action` (SPDX JSON) on every push/PR and
  **fails the build if `sbom.spdx.json` is missing, empty or has
  no SPDXID** — the step was best-effort before v1.1 and is now
  fail-closed. The SBOM artifact is uploaded on every run.
- `.github/workflows/release.yml` runs on every version tag push
  (`v*.*.*`):
  - cross-compiles `server`, `aipd` and `aip` for linux/amd64 and
    linux/arm64, with SHA-256 checksums;
  - generates the SBOM (verified, as in CI);
  - generates **SLSA Build Level 3 provenance** for the binaries
    via `slsa-framework/slsa-github-generator`
    (`generator_generic_slsa3.yml@v2.0.0`), attached to the
    release;
  - builds the container image, pushes it to
    `ghcr.io/tohyongcheng/agentic-identity-platform:<version>`,
    and signs it keylessly with **cosign/Sigstore** (OIDC).
  - creates the GitHub Release with the binaries, SBOM and
    checksums.
- **Honest scope:** the release workflow has not run yet — it
  runs for the first time on the v1.1.0 tag push. It cannot be
  executed in a dev VM (it needs GitHub Actions + OIDC +
  ghcr.io). Verify a release by checking the release page for
  the provenance attestation and the SBOM, and by running
  `cosign verify` on the image (command in the release body).
- Signed tags: releases are still tagged `vX.Y.Z` with a signed
  tag (`git tag -s v1.1.0 -m "..."`) as above; the release
  workflow is triggered by that tag push.

## Release checklist (v1.0)

1. `go test ./... -count=1 -race` green; `gofmt`/`go vet` clean.
2. Live Postgres conformance green (`DATABASE_URL` set, fresh DB).
3. `openapi.yaml` parses (CI does this) and version matches.
4. `CHANGELOG.md` entry dated.
5. `git tag -s vX.Y.Z`, push tag.
6. Verify the SBOM artifact exists for the tagged run (CI fails
   the build if it does not — this is a belt-and-braces check).
7. Verify the published image digest matches the tag and
   `cosign verify` passes on it; verify the SLSA provenance
   attestation is attached to the release.
8. Smoke-test the deployed `/healthz` (and TLS, if enabled).
