# Deploying the docs site on Railway

Railway does not serve static sites natively, so the docs site runs
as a second service in the **same** Railway project as the api — a
tiny container that serves the built `dist/` directory. The api
service is untouched: it keeps its own service, its own
`railway.toml` (repo root), and its own domain.

- **Project:** `agentic-identity-platform` (the same project as the
  api; auto-deploy on push to `main` is enabled)
- **Service:** `agentic-identity-docs` (new — create it; do not reuse
  the api service)
- **Source:** same GitHub repo
  `tohyongcheng/agentic-identity-platform`, branch `main`
- **Root Directory:** `docs-site`
- **Builder:** Dockerfile (`docs-site/Dockerfile`, multi-stage:
  Node 22 build → `serve` runtime)
- **Healthcheck:** `/llms.txt` (a real generated file — only 200
  when the build produced the site)
- **Env vars:** none required. Do **not** set `PORT` — Railway sets
  it and the image honours it.
- **Public URL pattern:**
  `https://agentic-identity-docs-production.up.railway.app`
  (Railway assigns the exact subdomain when the domain is
  generated; the `production` environment suffix follows the api
  service's pattern.)

## Deploy in 4 steps

### 1. Add the service to the existing project

In the Railway project canvas: **+ New → GitHub Repo** →
`tohyongcheng/agentic-identity-platform`, branch `main`. Name the
service `agentic-identity-docs`.

Do **not** create a new project — the docs belong next to the api so
both deploy from the same repo and the same push.

### 2. Set the root directory

Service → **Settings → Source → Root Directory** → `docs-site`.

This is the step that keeps the two services apart: with the root
directory set, Railway reads `docs-site/railway.toml` and builds
`docs-site/Dockerfile` only. The repo-root `railway.toml` and
`Dockerfile` (the api's) are never read for this service. If the
root directory is left empty, Railway would build the api image
instead — check the deploy log says `docs-site/Dockerfile` if the
deploy looks wrong.

### 3. Generate the domain

Service → **Settings → Networking → Generate Domain** (or add a
custom domain on a paid plan; Free has no custom domains). The
service gets a `*.up.railway.app` URL.

### 4. Deploy

Pushing to `main` deploys both services (auto-deploy is on for the
project). To deploy immediately: **Deployments → ⋯ → Redeploy**, or
trigger a redeploy from the service menu.

## What readers get

- **Docs home:** `https://<docs-domain>/` — Tutorials, How-to
  guides, Reference, Explanation (Diátaxis).
- **Agent-readable:** `https://<docs-domain>/llms.txt` and
  `/llms-full.txt`, plus per-page Markdown at `/<slug>/index.md`.
- **API reference:** `/reference/api/` — generated from
  `openapi.yaml` at build time.

## Verify

```sh
curl -s https://<docs-domain>/llms.txt | head -5   # 200, site index
curl -s -o /dev/null -w '%{http_code}\n' https://<docs-domain>/  # 200
```

## Free-plan limits to warn readers about

- First request after 5–10 min idle wakes a sleeping service —
  expect a few seconds' delay.
- The docs service counts as a second service in the project
  (Free plan: up to 3 services, 1 project). The api service is the
  first; a Postgres service would be the third.
- No custom domain on Free; the `*.up.railway.app` URL is the
  public address.

## What was NOT tested

- **No live Railway deploy was run for this branch.** There is no
  Railway account in this VM, and the `Dockerfile` was not built
  here (containers cannot start in this VM — `runc create failed:
  setns: operation not permitted`). The `railway.toml` schema
  (`[build] builder = "DOCKERFILE"`, `[deploy] healthcheckPath /
  restartPolicyType`) is the same one verified for the api service,
  and the static output was served locally with the same `serve`
  command (see below) — the first real deploy is the test. If
  Railway rejects a field, the deploy log will say which, and the
  fix is a one-line `railway.toml` change.

## Verify the static serving locally

```sh
cd docs-site
npm run build                    # static output in dist/
npx serve -s dist -l 18090 &     # same command the image runs (PORT=18090)
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18090/         # 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18090/llms.txt # 200
kill %1
```
