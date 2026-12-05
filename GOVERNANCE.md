# Governance

## Licence

Apache License 2.0.

## Maintainers

The project is maintained by its initial maintainer (Toh Yong Cheng, `tohyongcheng`) until a maintainer team is formed. Maintainers:

- review and merge pull requests,
- run releases (signed tags, SBOM),
- triage security reports,
- own the RFC process.

New maintainers are added by existing maintainers on sustained, high-quality contribution.

## Decisions — RFC / ADR

- **RFC** (Request for Comments): substantial changes — new adapters, new identity providers, protocol changes, dependency additions. Open a discussion, write the RFC in `docs/rfcs/`, get maintainer approval before building.
- **ADR** (Architecture Decision Record): significant decisions are recorded in `docs/adr/` with context, decision, and consequences.

## Releases

Semantic versioning. Releases are signed git tags with a changelog and an SBOM (`sbom.spdx.json`, generated in CI). Pre-1.0 versions may break APIs; breaking changes are called out in the changelog.

## No vendor lock-in

The architecture is provider-agnostic by design (see `docs/architecture.md`). Adapters are the only vendor-specific code, and the conformance suite in `docs/` defines what an adapter must prove.
