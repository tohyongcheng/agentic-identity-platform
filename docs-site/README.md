# Agentic Identity Platform — docs site

Developer-facing docs as a real docs site, built with [Cloudflare Nimbus](https://nimbus-docs.com/) (Astro-based, Nimbus 0.20.1, Astro 7.4.8, Node 22+) and organised by [Diátaxis](https://diataxis.fr/): Tutorials, How-to guides, Reference, Explanation.

## Run it locally

```sh
cd docs-site
npm install
npm run dev        # http://localhost:4321
```

## Build and check

```sh
npm run build      # static output in dist/
npm run lint:docs  # nimbus-docs lint (frontmatter + internal links)
npx @cloudflare/nimbus-docs check
```

Every page also ships as Markdown, and the whole site is indexed in `/llms.txt` (full text at `/llms-full.txt`) — Nimbus generates both at build time.

## Deploy

Static build — deploy `dist/` anywhere static files are served. With Cloudflare Pages / Workers:

```sh
npm run deploy     # wrangler deploy (predeploy runs astro check + build)
```

On Railway, the site runs as a second service (`agentic-identity-docs`)
in the same project as the api — a tiny container serving `dist/`
(`docs-site/Dockerfile`, `docs-site/railway.toml`). Full steps:
[`docs/deployment-docs-railway.md`](../docs/deployment-docs-railway.md).
Expected URL pattern:
`https://agentic-identity-docs-production.up.railway.app` (Railway
assigns the exact subdomain when the domain is generated).

The canonical origin is set in `astro.config.ts` (`site`). Update it when the docs domain moves — it drives canonical URLs, OG images, robots.txt, sitemap, and the links in `/llms.txt`.

## Content

Pages live in `src/content/docs/`, one folder per Diátaxis quadrant:

- `tutorials/` — first run, first agent, first OAuth grant (runnable end to end)
- `how-to/` — deploy (Compose / Helm / Railway), OAuth, OIDC + SCIM, Cedar-full, key rotation, revoke + audit, add an adapter
- `reference/` — API (generated from `openapi.yaml`, see below), configuration, CLI, error codes
- `explanation/` — architecture, threat model, delegation, revocation, HA/shared state

The API reference is generated, not hand-written:

```sh
python3 docs-site/scripts/generate-api-reference.py
```

Re-run it whenever `openapi.yaml` changes, and commit the result.

## Versions

Pinned by `package-lock.json`: `@cloudflare/nimbus-docs` 0.20.1, `astro` 7.4.8. Node 22.23.4+ required. Pre-1.0 framework — check `npx @cloudflare/nimbus-docs outdated` before upgrading, and follow the migration guide in `docs-site/AGENT.md`.
