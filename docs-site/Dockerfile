# Docs site — static server image for Railway.
#
# Multi-stage: Node 22 builds the Astro/Nimbus static site, then a tiny
# runtime stage serves dist/ with `serve` (Vercel's maintained static
# server, single-process, no config files to template).
#
# Railway does not serve static sites natively, so this image is the
# docs service: it listens on $PORT (honoured here, like the api server
# honours $PORT in cmd/server/main.go). Railway sets $PORT at runtime;
# the default below is only for local `docker run` without -e PORT.
#
# Build context: the docs-site/ directory (set "Root Directory" to
# docs-site in the Railway service settings). See railway.toml in this
# directory and docs/deployment-docs-railway.md for the full setup.

# ---- Build stage -------------------------------------------------------
FROM node:22-bookworm-slim AS build
WORKDIR /app

# Install deps first (cached layer) — package-lock.json pins
# @cloudflare/nimbus-docs 0.20.1 / Astro 7.4.8.
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

# ---- Runtime stage -----------------------------------------------------
FROM node:22-alpine AS runtime
WORKDIR /app

# `serve` is the only runtime dependency. Pin the major version; the
# exact version is recorded in the build log (npm install -g serve@14).
RUN npm install -g serve@14 --no-audit --no-fund && \
    npm cache clean --force

COPY --from=build /app/dist ./dist

# Single-page-app fallback (-s) so deep links (e.g. /tutorials/first-run/)
# serve the built page instead of 404ing; clean URLs are preserved.
# $PORT is expanded by the shell form of CMD. Railway always sets it.
CMD ["sh", "-c", "serve -s dist -l ${PORT:-8080}"]
