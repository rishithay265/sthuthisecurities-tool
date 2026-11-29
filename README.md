# Sthuthi Securities

**AI agentic swarm cybersecurity assessment for authorized web & SaaS apps.**
You give it a target URL and a test login; a swarm of agents maps the application,
tests its security controls, verifies what it finds against the live app, and returns
a senior-pentester-grade report — **proof, not maybes**.

Built to `AI-Pentest-Swarm-BUILD-PLAN.md`, informed by the reverse-engineering teardown
of the reference tool (`Pentest-Swarm-AI-reverse-engineering-report.md`). Every design
decision closes a specific finding from that report. **Vercel-native from the first commit.**

---

## What this build is (and isn't)

This is **v0.1 — Phase 0 + the Phase 1 thin slice** of the plan, running as a Vercel app:

- ✅ A polished control-plane UI (intake → live run → professional report).
- ✅ A **real, bounded, pure-Python assessment engine** that honors every §1 invariant:
  fail-closed scope boundary, authorization gate, tamper-evident audit, proof-not-maybes
  verification, honest coverage, and a standards-aligned report.

**Serverless boundary (honest).** A *full* deep-swarm campaign — spawning external tools
(nuclei/sqlmap/…), container-sandboxed PoC execution, multi-minute autonomous runs — **cannot
run inside a Vercel serverless function** (short-lived, stateless, no Docker, no arbitrary
subprocesses). So the Vercel app runs a **bounded, non-destructive assessment**: authenticated
mapping, security-control assertion, and differential access-control (BOLA) testing, all
externally verified. The engine package is deliberately portable so the **worker tier** (a
long-running host) can run the full swarm later behind the same interface, without changing
the UI or API.

---

## Architecture

```
Next.js UI (Vercel)  ──POST /api/scan──▶  Python serverless fn  ──▶  engine/ (portable core)
  app/, components/                          api/scan.py                orchestrator → agents → oracles → report
```

Engine package (`engine/`), faithful to the plan:

| Module | Invariant | Role |
|---|---|---|
| `netgate.py` | I1, I2 | The only door to the network. Scope is parsed (`ipaddress`/`urllib`), not regex-matched; every request + redirect hop validated. |
| `httpclient.py` | I1 | The only HTTP client. Redirects followed manually, each hop re-checked. |
| `authz.py` | I10 | Authorization gate — a login is **not** authorization. Fail-closed. |
| `audit.py` | I6, I7 | Hash-chained, tamper-evident, secret-redacting event log. |
| `findings.py` | §3.2 | Typed findings + pheromone-decay blackboard. |
| `oracles.py` | I8 | Non-LLM proof: differential access, cookie/header control assertions. |
| `agents.py` | §3.4 | Serverless-safe swarm agents: session, mapping, control checks, BOLA. |
| `llm.py` | I4 | Injection-safe prompting; LLM writes prose over verified facts, never a source of findings. No refusal-override. |
| `coverage.py` | I9 | Honest coverage with a **required** cause — never "all clear" when nothing ran. |
| `report.py` | §3.9 | Senior-grade report: exec summary, scope, methodology (WSTG/OWASP/CWE/CVSS), per-finding evidence, remediation. |
| `orchestrator.py` | I3 | One engine entrypoint. No silent no-op flags. |
| `scheduler.py` | §3.3 | Worker-tier stigmergic swarm core (ported from the reference `scheduler.go`): async blackboard, trigger-predicate agents, budgets that bite, installed rate limiter. |
| `chains.py` + `data/` | — | The reference tool's **13 CVE verification chains + 9 playbooks**, ported verbatim (the exact build REA confirmed as `45ccf175…`), as read-only intelligence. |

The orchestrator drives the swarm through `scheduler.py` as its **real execution
path** — a recon agent maps the app and emits a `mapped` event; control, injection,
CORS, and access-control agents all trigger on it and run concurrently, writing
verified findings to the shared blackboard. Completion is by quiescence (emergent),
not a hard-coded sequence.

**Vuln classes checked (each externally verified — proof, not maybes):**
broken object-level authorization (3-way differential BOLA), reflected input / XSS
(reflection oracle), error-based **and** time-based blind SQL injection (timing
oracle), **blind SSRF confirmed by an out-of-band callback** (OOB oracle), **JWT
`alg=none` signature bypass** (typed jwt adapter), CORS misconfiguration, open
redirect, missing security headers, insecure session cookies, verbose error / stack
disclosure, version disclosure, directory listing.

**Live oracles (I8):** differential, reflection, **timing** (statistical delay),
and **OOB** (pluggable collaborator via `STHUTHI_OOB_URL`; a hosted one runs on the
worker tier). All proven live in `tests/test_advanced.py`.

**Typed tool adapters** (`tools.py`, closes S1/S11): `httpreq` (typed scoped request)
and `jwt` (decode / forge-none / forge-hmac) — structured, validated params, no
shell, no free-text argv.

**PoC generation** (`poc.py`, §3.7): every High/Critical finding gets a self-contained,
**AST-safety-scanned** PoC. Execution is gated behind a `Runner` — `DisabledRunner`
(serverless: generation only, honest refusal) vs the worker tier's sandboxed runner.

**Auth flows** (`agents.py`, §3.8): declarative `form` / `json` (bearer-in-body) /
`bearer` login, multi-identity for access-control testing.

**RBAC** (`rbac.py`): `STHUTHI_API_KEYS` maps bearer keys → roles (admin/operator/
viewer); `/api/scan` requires scan rights when configured (SSO/SCIM = worker tier).

**Durable history on Vercel Blob — no external database** (`app/api/reports/route.ts`,
`@vercel/blob`): finished reports are saved to Blob and listed/reopened from the UI.
Link a store once with `vercel blob store add`; Vercel auto-injects
`BLOB_READ_WRITE_TOKEN`. Fail-soft: no store → history is just empty, scans still
work. (The worker tier can also keep local SQLite history via `store.py`; a Postgres
path exists in `board_pg.py` but nothing requires it.)

**Worker tier** (`python -m worker`): the same engine + scheduler as a long-running
process for long campaigns, a hosted OOB collaborator, and sandboxed PoC execution —
deliberately off-Vercel, reusing `engine/` unchanged.

**Deliverables:** the UI renders the professional report and offers a real branded
**PDF** (`report_pdf.py`, reportlab — §4.5), a server-rendered standalone HTML report
(print → PDF), and JSON.

### Which report findings each invariant closes

S2/S3 (scope regex + egress escape) → `netgate` + `httpclient`; S4 (unsandboxed PoC) → worker-tier
sandbox (not run on Vercel); S5/S6 (unauth API, CORS/rebinding) → `api/scan.py` auth + allowlisted
origins; S8/S12 (prompt injection, refusal-override) → `llm` data channel, no override; S9/§5.5 (audit)
→ `audit` hash chain, UI is read-only; §5.2 (dropped scope fields) → full `Scope` propagated; §5.7/§7.4
(dishonest zero-finding) → `coverage` required cause; §4 (claims vs code) → this README states exactly
what runs.

---

## Local development

```bash
# 1. Boundary gate (stdlib only) — 19/19 scope-bypass corpus must be GREEN
python3 tests/test_netgate.py

# 2. Engine + serverless tests (need httpx + PyYAML; use the venv below)
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 tests/test_e2e.py              # orchestrator + swarm scheduler vs a local mock app
python3 tests/test_advanced.py         # live timing / OOB-SSRF / JWT-alg-none oracles + PoC gen
python3 tests/test_api.py              # the real /api/scan serverless function, over HTTP

# 3. Web app
npm install
npm run dev                            # http://localhost:3000
# For a live /api/scan locally, use the Vercel CLI dev server (runs Python fns):
#   vercel dev
```

The e2e test spins up a local mock vulnerable app (authorized, on loopback) and drives
the real `run_campaign` orchestrator through the full pipeline, asserting it produces
exactly the expected verified findings — including exactly **one** BOLA with no
public-page false positives (a guarded regression).

Optional env (`.env.local`, see `.env.example`): `ANTHROPIC_API_KEY` enables an LLM-drafted
executive summary **over verified facts only**; the engine runs fully without it.

---

## Deploy to Vercel (CLI)

```bash
npm i -g vercel          # if not installed
vercel login
cd sthuthisecurities
vercel                   # preview deploy; links/creates the project
vercel --prod            # production deploy
```

Vercel auto-detects the Next.js app and the Python functions in `/api`. `vercel.json` sets
`maxDuration` (60s for `/api/scan`) and memory. Set `ANTHROPIC_API_KEY` and any
`STHUTHI_ALLOWED_ORIGINS` in **Project → Settings → Environment Variables**.

> **maxDuration note:** 60s requires a Vercel plan that allows it (Hobby caps lower). Keep the
> assessment bounded; the worker tier handles long campaigns.

---

## Responsible use

Authorized testing only. A login credential is **not** authorization — the operator must attest
ownership or a testing contract, and scope is pinned to the target and enforced fail-closed.
The tool is non-destructive by design: no exploit payloads are delivered; verification uses
differential and control-assertion oracles, not weaponized exploitation.

---

## Roadmap (from the build plan)

- **Phase 2** — OOB + timing oracles; real container-sandboxed PoC execution (worker tier).
- **Phase 3** — full vuln-class breadth; multi-identity auth flows; typed tool adapters.
- **Phase 4** — worker-tier swarm daemon, Postgres blackboard, campaign history, RBAC/SSO.
- **Phase 4.5** — branded client-grade PDF; executive prose over verified facts; rubric-reviewed.
- **Phase 5** — tamper-evident signed audit; egress jail; "claims = code" release gate.
