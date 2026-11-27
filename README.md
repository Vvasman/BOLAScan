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

## Validated against
- **Custom lab** (`labs/lab_api`, FastAPI): every planted vuln confirmed with the right class and
  no negative control confirmed — matched **structurally** (method + template + variant family),
  not by title substring — enforced by `tests/e2e`. The lab includes anti-overfit traps (a 429
  throttle, a >20 KB list, legit data containing the word "Forbidden", a strict-schema create, a
  read-only search POST) and the suite also asserts **zero state-changing requests are sent in
  read-only mode** and that all mutations are restored after a `--allow-mutations` run.
- **OWASP Juice Shop**: finds the Basket IDOR (`/rest/basket/{id}`), user/feedback/basket-item
  IDORs, and unprotected listings, on a read-only pass. The e2e seeds a few known paths; run it
  once with `seed_paths` removed to measure discovery honestly.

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
- **Sessions stay live** — `test` re-authenticates on token expiry and backs off on HTTP 429, so a
  dead session or a throttle can't silently turn real findings into "rejected".
