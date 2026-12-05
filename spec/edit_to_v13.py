"""Build spec v1.3 from the v1.2 source (.src/index.html).

Changes:
1. Version bump 1.2 -> 1.3 (cover + footers), plus "New in v1.3" line.
2. TOC: add Section 25 (reference implementation status).
3. Section 4A: remove Nango as a delegation substitute for the core path;
   "OpenBao / Vault" -> "OpenBao (not Vault Enterprise)"; record the
   v1.2 Section 14 vs Section 4A contradiction as resolved in favour of
   Section 14 / Principle P10.
4. Section 14: Nango demoted to a non-core, edge-only alternative.
5. Section 16: broker breadth vs rigour risk qualified by P10.
6. New Section 25 (two pages): reference implementation status at v1.0,
   with what is built per version and what is honestly still stubbed.
"""
import pathlib

base = pathlib.Path.home() / "workspace/goals/omnigent-localhost-browsing-for-northflank-sandbox/files/agentic-identity-security-architecture/.src/index.html"
t = base.read_text()
print("before pages", t.count('class="page"'))


def rep(old, new, n=1):
    global t
    assert old in t, f"MISSING: {old[:90]}"
    t = t.replace(old, new, n)


# 1. Version bump v1.2 -> v1.3 everywhere (cover + footers)
t = t.replace("Version 1.2", "Version 1.3").replace("— v1.2", "— v1.3")

# 2. TOC: add Section 25 entry after the Acceptance criteria line
rep("<li><b>Acceptance criteria</b> — how you know an implementation meets this spec</li>",
    """<li><b>Acceptance criteria</b> — how you know an implementation meets this spec</li>
<li><b>Reference implementation status (Section 25)</b> — built at v1.0, and what is still stubbed</li>""")

# 3. Conventions callout: note v1.3
rep("<b>New in v1.2:</b> Section 8A defines the ideal secrets integration — and requires that every security control it depends on is available in a free, open source release, with no enterprise or paid tier in the core path.",
    """<b>New in v1.2:</b> Section 8A defines the ideal secrets integration — and requires that every security control it depends on is available in a free, open source release, with no enterprise or paid tier in the core path. <b>New in v1.3:</b> Section 4A corrected (v1.2 contradiction with Section 14 / P10 resolved in favour of Section 14 / P10); Section 25 records implementation status at v1.0.""")

# 4a. Section 4A substitution table: Delegation row — Nango out of the core path
rep("<td>Zalando broker, Nango, or your IdP / broker if it models per-agent consent</td>",
    "<td>Zalando broker, or your IdP / broker if it models per-agent consent</td>")

# 4b. Section 4A substitution table: Vault / Broker row — OpenBao, not Vault Enterprise
rep("<td>Infisical, OpenBao / Vault, cloud KMS-backed vault</td>",
    "<td>Infisical, OpenBao (not Vault Enterprise), cloud KMS-backed vault</td>")

# 4c. Section 4A correction box, after the substitution table
rep("<h3>Partial adoption patterns — what you get, and what you do not</h3>",
    """<div class="warn"><b>Correction in v1.3 — the Section 4A vs Section 14 contradiction, resolved.</b> v1.2 listed Nango as a substitute for the delegation broker and “OpenBao / Vault” as a vault substitute. Both contradict Section 14 and Principle P10, which require every security control in the core path to be available in a free open source release. The contradiction is resolved in favour of Section 14 / P10: <b>Nango is not a substitute for the delegation broker in the core path.</b> A broad-coverage vault may be used only at the edge, for SaaS breadth, and only where its audit, rotation, dynamic-secret and revocation controls are available without a paid tier — its audit sits behind a paid tier, so it does not meet that test today. <b>OpenBao is the free substitute</b> where a Vault-compatible API is wanted; no Vault Enterprise edition is in the core path.</div>
<h3>Partial adoption patterns — what you get, and what you do not</h3>""")

# 5. Section 14: User OAuth broker row — Nango as a non-core, edge-only alternative
rep("<td><b>Adopt Zalando Agentic Identity Broker</b> for grant semantics; evaluate Nango where SaaS breadth (1,000+ APIs) matters more than delegation rigour.</td>",
    "<td><b>Adopt Zalando Agentic Identity Broker</b> for grant semantics. A broad-coverage vault (for example Nango) is a non-core alternative for SaaS breadth (1,000+ APIs) at the edge only — never a substitute for the delegation broker in the core path (see the Section 4A correction).</td>")

# 6. Section 16: broker breadth vs rigour — qualify the hybrid by P10
rep("Decision needed per integration tier — a hybrid (broker for sensitive, vault for long-tail) is acceptable if both feed the same gateway and audit.",
    "Decision needed per integration tier — a hybrid (broker for sensitive, vault for long-tail) is acceptable if both feed the same gateway and audit, and only where the vault’s audit, rotation, dynamic-secret and revocation controls are available without a paid tier (Principle P10); a paywalled vault is not acceptable even for the long tail in the core path.")

# 7. New Section 25 (two pages) before the end of the document
new_pages = r'''
<div class="page">
<h2>25 &nbsp; Reference implementation status — v1.0</h2>
<p>This section records what the reference implementation — the Agentic Identity Platform (Go, Apache 2.0) — has built against this spec, at version 1.0.0, as of 5 December 2026. It is a status record, not a conformance claim: the acceptance criteria in Section 24 remain the test, and anything listed as stubbed on the next page is not conforming until it is built and tested. The v0.4a–v1.0 branches were developed in parallel from a common base, so test counts are per branch, not a merged total; merging them in order takes the highest version (v0.4b 0.4.1, v0.4d 0.4.2, v0.4e 0.4.3, v0.5 0.5.0, v0.5b 0.5.1, v1.0 1.0.0). GitHub main is v0.4.0 (OpenTelemetry); the later branches are local and unpushed at the time of writing.</p>
<table>
<tr><th style="width:20%">Area (spec)</th><th style="width:42%">Built</th><th style="width:10%">Version</th><th>Evidence</th></tr>
<tr><td>Step-up approvals (§7)</td><td>Pending-approval workflow: 202 step-up response, one approver for write / send, two distinct approvers for critical (delete) actions, no self-approval, single-use resume</td><td>v0.4a</td><td>179 top-level tests, <code>go test -race</code> green</td></tr>
<tr><td>Rate limiting + sender constraint (§5, §10)</td><td>Per-agent / grant / destination token buckets, 429 + <code>Retry-After</code>; DPoP (RFC 9449, Ed25519) proof tokens, replay-checked</td><td>v0.4b</td><td>221 tests</td></tr>
<tr><td>Signed audit + SIEM (§11)</td><td>SHA-256 hash-chained append-only audit, verify endpoint, retention anchors, file / webhook SIEM export</td><td>v0.4c</td><td>195 tests; 7 tamper cases all fail verification</td></tr>
<tr><td>Real SPIRE + SSF / CAEP (§5, §11)</td><td>go-spiffe gRPC Workload API client, SVID rotation cache; signed SETs, <code>/v1/signals/latency</code> against the 10 s target</td><td>v0.4d</td><td>197 tests; in-process propagation 68 µs</td></tr>
<tr><td>Sub-agent chain + keys (§6, §8A)</td><td>Broker-verified <code>act_chain</code>, permission intersection, per-tenant depth (default 3, 1–10); per-team DEK, master-key rotation, crypto-shredding</td><td>v0.4e</td><td>199 tests</td></tr>
<tr><td>Live adapter + conformance (§9, §19)</td><td>Docker adapter (Engine API, <code>NetworkMode: none</code>, placeholder injection); conformance suite (bypass, secret-scan, destroy, cross-tenant); live Postgres 16 conformance</td><td>v0.5</td><td>190 tests</td></tr>
<tr><td>Tool registry + MCP / A2A (§7, §10)</td><td>SHA-256 description hash verified before the PDP; Ed25519 signed Agent Cards; <code>/mcp</code> and <code>/a2a</code> through the same gateway path, no bypass</td><td>v0.5b</td><td>191 tests</td></tr>
<tr><td>HA, TLS, API completeness (§12, §22)</td><td>Advisory-locked audit appends, Helm PDB / probes / ingress, in-process TLS (min 1.2), per-team policy (narrowing only), team quotas, Idempotency-Key replay, cursor pagination, <code>aip</code> CLI, CHANGELOG / MAINTAINERS</td><td>v1.0</td><td>206 tests; TLS handshake smoke-tested live</td></tr>
<tr><td>Observability (§11)</td><td>OpenTelemetry traces, metrics and structured logs, with a redaction denylist (no token values in spans)</td><td>v0.4.0</td><td>162 tests</td></tr>
<tr><td>Live demo</td><td>Railway Hobby deployment, demo login only, ephemeral data: <code>agentic-identity-platform-production.up.railway.app</code>, <code>/healthz</code> ok</td><td>v0.4.0</td><td>Verified live 5 Dec 2026</td></tr>
</table>
<div class="footer"><span>Agentic Identity Security Architecture — v1.3</span><span>18</span></div>
</div>
<div class="page">
<h3 style="font-size:15pt;border-bottom:2.5pt solid #0e7c7b;padding-bottom:6pt;color:#0f2040;margin-top:0">25 (continued) &nbsp; Still stubbed — honestly</h3>
<p>Each item below is a known gap against Sections 21–24. None of them is claimed as done anywhere in this document.</p>
<ul>
<li><b>No cloud-provider adapter is live.</b> E2B, Daytona, Modal, Vercel, Cloudflare, Microsandbox and Northflank adapters are not-configured stubs; no API keys exist in the test environment and none were created. Docker is the only live adapter, and containers cannot start in the test VM (runc <code>setns</code> not permitted), so <code>docker compose up</code> and live container execution are blocked there, not claimed.</li>
<li><b>No live SPIRE server / agent test.</b> The v0.4d client has not been tested against a real SPIRE agent; JWT-SVIDs are not wired, and there is no SPIRE bundle verification on the gateway side.</li>
<li><b>No live multi-replica Kubernetes test.</b> HA fail-closed is implemented (advisory locks, PDB, probes) but no cluster was available; the Helm chart was not rendered (no helm binary in the test environment).</li>
<li><b>Tool registry and Agent Cards are in-memory.</b> They do not survive a restart; there is no card revocation list yet, and no cross-platform card trust.</li>
<li><b>Idempotency store and quota counters are per-replica.</b> A shared store is the next release; a multi-replica deployment can double-apply an idempotent request until then.</li>
<li><b>Release engineering is incomplete.</b> SLSA provenance generation and cosign signing are post-1.0; no signed tags have been created.</li>
<li><b>Revocation plumbing gaps.</b> No SSF retry / backoff queue (a down receiver misses events until the next revoke), no persistent <code>jti</code> replay store, no IdP CAEP receiver profiles, no provider-side token revocation on revoke.</li>
<li><b>Permission-set and chain gaps.</b> Named permission sets are checked by equality, with no subset registry yet; chain hops are verified against live grants, not per-hop session tokens; there is no per-hop attestation (attestation covers the leaf workload only).</li>
<li><b>Live Postgres conformance needs a fresh / empty database per run.</b> One end-to-end test flaked once under full-suite <code>-race</code> load (dev-login 404, not reproduced in isolation) and is being watched.</li>
</ul>
<h3>What this status means for adoption</h3>
<p>The reference implementation is usable today for evaluation and for a single-team deployment where the stubbed items are understood and accepted: it enforces the core guarantees — placeholder-only agents, per-call policy with step-up, short-lived audience-bound tokens, hash-chained audit, and measured revocation — on the Docker and local adapters. It is not yet an enterprise fleet deployment: multi-replica HA, cloud adapters, persistent registry state and signed releases are the work that remains before a Section 24 conformance claim can be made. That work is tracked in the open, in the same repository, and each item above names the test that will close it.</p>
<div class="footer"><span>Agentic Identity Security Architecture — v1.3</span><span>19</span></div>
</div>
'''
anchor = '</body></html>'
assert anchor in t, "body close anchor missing"
t = t.replace(anchor, new_pages + '\n</body></html>', 1)

base.write_text(t)
print("after pages", t.count('class="page"'), len(t))
