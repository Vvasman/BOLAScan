# BOLAScan

A scanner for **OWASP A01:2025 Broken Access Control** / **API1:2023 Broken Object Level
Authorization (BOLA/IDOR)**.

You supply credentials for N roles. BOLAScan crawls the app, maps the API attack surface,
**harvests the object identifiers each identity owns**, then **rebuilds** requests so one
identity targets another's objects — detecting IDOR/BOLA, horizontal & vertical privilege
escalation, mass assignment, path/verb authz bypass, JWT tamper, and CORS misconfig.

Unlike blind token-swap replay (Burp Autorize), BOLAScan substitutes *dynamic, harvested*
values — e.g. a low-priv user changing permissions on a high-priv user's group id with their
own user id in the body — and verifies the crossed boundary with concrete observed results.

The Python engine is the **hunter**; a companion Claude skill is an **independent adversarial
verifier** that grades each candidate `confirmed` / `needs_validation` / `rejected`.

> Authorized security testing only. Run against staging / systems you own or are permitted to test.

See `PROGRESS.md` for build status and `docs/` for the auth & validation research.

## See it in action

A read-only pass against the local lab — `auth-check`, a full `run`, and the graded report
with concrete boundary-and-result evidence and a per-role repro curl:

![Example run: auth-check, run, and graded report](docs/img/example-run.png)

Every run also emits an **interactive, BloodHound-style attack-path graph**
(`bacscan graph -o paths.html`) — identities → endpoints → the victim they expose, edges
coloured by verdict (**red = confirmed, amber = needs-validation**). Each IDOR reads as one
`attacker → endpoint → victim` path, and back-and-forth access collapses into a single
bidirectional line:

![Attack-path graph overview](docs/img/attack-graph.png)

Drag nodes to rearrange, switch between a layered and a force layout, toggle *confirmed-only*,
and **click any node to isolate just its attack paths** and read the evidence (attack family,
CWE, and the concrete observed result) — here the `/api/documents/{}` IDOR, confirmed because
the attacker's response matches the victim's private object (sim=1.00) and differs from the
bogus-id control (sim=0.18):

![Isolating one finding's paths with evidence](docs/img/attack-graph-focus.png)

A rendered sample is checked in at [`docs/attack-paths.example.html`](docs/attack-paths.example.html)
(open it in a browser — it's self-contained bar a CDN script for the graph library).

## Quick start
```bash
./install.sh                             # venv + deps + chromium + skill symlink
. .venv/bin/activate
bacscan auth-check -c scan.yaml          # verify roles authenticate & are distinct
bacscan run -c scan.yaml                 # discover → harvest → test → report (read-only)
bacscan run -c scan.yaml --allow-mutations   # also test writes via the safe canary engine
bacscan graph  -c scan.yaml -o paths.html    # BloodHound-style attack-path graph
```
A config template is in `skill/bola-scanner/references/scan.example.yaml`.

## How it works
1. **auth-check** — logs in every role, resolves each principal (JWT claims or a whoami probe),
   and refuses to continue if two roles collapse to the same principal.
2. **discover** — maps the API surface per role: OpenAPI, HAR/Postman, static-JS extraction, a
   headless Playwright crawl, and imports from ReconSpider/katana/gau/waybackurls/Burp/ZAP.
3. **harvest** — builds a *ValueGraph* of which object ids each identity **owns**, using
   identity-context (JWT claims, self endpoints, singular fields) so a public catalog id never
   masks a real user id.
4. **test** — rebuilds cross-identity requests with the victim's harvested ids: foreign-object
   substitution (incl. a sequential-id neighbour probe), mixed-ownership composition (victim
   container + attacker principal), header injection, parameter pollution, read-like POST/GraphQL
   body substitution, mass assignment (on update **and** create), JWT tamper, and path/header
   bypass. The bogus-id control is rebuilt **structurally** (never a string replace) so a victim
   id can't corrupt the host or an unrelated field. Writes are confirmed by a **canary** (create →
   attack → owner read-back with a field-level diff → cleanup), never fired blind, and journalled
   so an interrupted run can be undone with `bacscan cleanup`.
5. **grade** — each candidate is `confirmed` / `needs_validation` / `rejected` with a concrete
   boundary-and-result and a reproducing curl (in the role's own auth scheme). A markerless match
   that can't be proven victim-specific stays `needs_validation`, not `confirmed`. The companion
   Claude skill re-verifies adversarially; `bacscan show <fingerprint>` dumps the stored evidence.

The scanner keeps itself honest about what it *didn't* cover: every endpoint/pair/variant lands in
a **coverage ledger**, each identity's request outcomes are tallied, and the report prints a
**Coverage** section plus a `SCAN DEGRADED` banner if a session was lost mid-scan — so "0 findings"
can never be confused with "tested nothing".

## Testing & results

Validated against a custom lab and a local OWASP Juice Shop.

**Custom lab** (`labs/lab_api`, FastAPI — 34 endpoints, 4 roles incl. anonymous). A
controlled target with planted vulns *and* negative controls, plus deliberate anti-overfit
traps: a 429 throttle, a >20 KB list body, legitimate data containing the word "Forbidden",
a strict-schema create, and a read-only search POST. The `tests/e2e` suite matches findings
**structurally** (method + template + variant family), not by title substring — every
planted vuln confirmed, no negative control confirmed. The same suite asserts **zero
state-changing requests are sent in read-only mode** and that every mutation is restored
after an `--allow-mutations` run. Bundled suite: **58 unit tests** (auth/refresh, crawler,
scoring, mutators, canary, session-guard, scope, harvest) + **6 e2e** (5 lab, 1 Juice Shop).

**OWASP Juice Shop** (local, read-only pass, 3 roles). From 47 discovered endpoints the
engine raised **26 cross-boundary candidates → 8 confirmed, 18 `needs_validation`**. The 8
confirmed are genuine horizontal BOLA/IDOR: the canonical Basket IDOR
(`GET /rest/basket/{id}`), the user IDOR (`GET /api/Users`, `GET /api/Users/{id}`),
`GET /api/Feedbacks/{id}`, `GET /api/BasketItems/{id}`, and an `authentication-details`
leak. The other 18 stay `needs_validation` rather than asserted — a markerless match it
can't prove is victim-specific is never promoted to `confirmed`. The e2e currently seeds a
few known paths, so it doesn't yet measure discovery; run it with `seed_paths` removed to
see true crawl recall.

## Honest limitations

- **`needs_validation` is doing real work.** The grading is deliberately conservative: real
  issues often land in `needs_validation` for a human (or the companion verifier skill) to
  confirm. The `confirmed` list alone understates what's there.
- **Mutation runs can contaminate the target.** An interrupted `--allow-mutations` run can
  leave state changed (e.g. a role elevated) before restore completes. `bacscan cleanup`
  replays the undo journal, but a hard-killed process can't journal its last write — re-seed
  staging after any interrupted mutation run.
- **Mid-scan token refresh is verified against a local rotating-token server**, not yet
  against a live app. Short-lived-token targets can still lose a session mid-scan; the run
  is flagged `SCAN DEGRADED` when that happens.
- **No browser-based login yet** — SPAs that require a real browser login flow aren't
  authenticated, so that surface goes untested.
- **Crawler blind spots:** shadow DOM, canvas-rendered UIs, and drag-and-drop aren't
  exercised; GraphQL support is limited.
- **"0 findings" ≠ secure.** Discovery recall is bounded by what the crawl/import sees — the
  coverage ledger and `SCAN DEGRADED` banner exist so an empty result isn't mistaken for a
  clean bill of health.

## Key design choices
- **Identity isolation** — a captured request is stripped of ALL auth before the next identity's
  is applied (fixing the classic Autorize false-negative where a leftover cookie succeeds as the
  old user). Configured cookies are scoped to the target host, so a session never leaks off-origin.
- **Three-verdict grading** adapted from Cloudflare's security-audit-skill: `needs_validation`
  means one exact unresolved fact, not "low confidence".
- **Safe by default** — read-only unless `--allow-mutations`; discovery and the browser crawl both
  run through the scope gate and rate limiter, auth headers are never sent off-origin, and the
  crawler records state-changing requests without firing them. Writes use canary objects with an
  owner read-back; a scope gate blocks out-of-origin and destructive paths. An interrupted
  mutation run is undone with `bacscan cleanup`.
- **Sessions try to stay live** — `test` attempts re-authentication on token expiry and backs off
  on HTTP 429, so a dead session or a throttle is less likely to silently turn real findings into
  "rejected". This refresh path is verified against a local rotating-token server but not yet
  confirmed against a live app; a run that loses a session is flagged `SCAN DEGRADED`.
