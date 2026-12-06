#!/usr/bin/env python3
"""Regenerate docs-site/src/content/docs/reference/api.mdx from openapi.yaml.

Run from the repo root:  python3 docs-site/scripts/generate-api-reference.py
The generated file is committed; re-run it whenever openapi.yaml changes.
"""
import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = yaml.safe_load((ROOT / "openapi.yaml").read_text())
paths = spec["paths"]

def group(p):
    if p.startswith(("/v1/exchange", "/v1/mint", "/v1/revoke", "/v1/rate-limits", "/v1/tokens")):
        return "Broker — exchange, mint, revoke"
    if p.startswith("/v1/gateway") or p in ("/mcp", "/a2a"):
        return "Gateway"
    if p.startswith("/v1/approvals"): return "Approvals (step-up)"
    if p.startswith(("/v1/tenants", "/v1/teams", "/v1/agents", "/v1/grants",
                     "/v1/connections", "/v1/policies", "/v1/sessions",
                     "/v1/revocations", "/v1/permission-sets", "/v1/policy-tools")):
        return "Tenants, teams, agents, grants, connections, policies"
    if p.startswith(("/v1/keys", "/v1/secrets")): return "Keys and secrets"
    if p.startswith("/v1/audit"): return "Audit"
    if p.startswith("/v1/attest"): return "Attestation"
    if p.startswith(("/v1/adapters", "/v1/sandbox")): return "Sandboxes and adapters"
    if p.startswith(("/auth", "/v1/me", "/scim")): return "Auth, OIDC, OAuth, SCIM"
    if p.startswith("/v1/signals"): return "Revocation signals (SSF/CAEP)"
    if p.startswith(("/v1/tools", "/.well-known")): return "Tool registry and signed agent cards"
    if p.startswith(("/healthz", "/v1/local")): return "Health and local status"
    return "Other"

groups = {}
for p, item in sorted(paths.items()):
    for method, op in sorted(item.items()):
        if method not in ("get", "post", "put", "patch", "delete"):
            continue
        groups.setdefault(group(p), []).append((method.upper(), p, (op.get("summary") or "").strip()))

lines = [
    "---",
    "title: API reference",
    f"description: Every endpoint of the Agentic Identity Platform API (v{spec['info']['version']}), generated from openapi.yaml — {len(paths)} paths, OpenAPI 3.1.",
    "sidebar:",
    "  order: 1",
    "---",
    "",
    f"Full machine-readable spec: [`openapi.yaml`](https://github.com/tohyongcheng/agentic-identity-platform/blob/main/openapi.yaml) (OpenAPI 3.1, **{len(paths)} paths**). CI validates that it parses and has at least 40 paths. This page is generated from that spec — if it and the spec disagree, the spec wins; please file an issue.",
    "",
    "Base URL: `http://localhost:8080` (local) or your server's URL. All `/v1/*` endpoints are JSON in, JSON out. Most need a session cookie from login; `/healthz` needs no auth. See [Errors](/reference/errors/) and [Configuration](/reference/configuration/) for the auth and env-var details.",
    "",
]
for g, rows in groups.items():
    lines.append(f"## {g}\n")
    lines.append("| Method | Path | Summary |")
    lines.append("|---|---|---|")
    for m, p, s in rows:
        # Escape bare {…} in summaries: MDX parses them as JSX expressions.
        s = re.sub(r"(?<!`)\{([A-Za-z_][^}]*)\}(?!`)", r"`{\1}`", s)
        lines.append(f"| `{m}` | `{p}` | {s.replace('|', chr(92)+'|')} |")
    lines.append("")
dest = ROOT / "docs-site/src/content/docs/reference/api.mdx"
dest.write_text("\n".join(lines))
print(f"wrote {dest} ({len(paths)} paths)")
