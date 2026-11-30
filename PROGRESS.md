# BOLAScan — Progress Log  ·  STATUS: v1 hardened (P0–P4 of the critique remediation)

> A fresh session should read this file first, then `docs/auth-research.md`.

## Hardening pass 2 (2026-11-30, branch `hardening`)
- **Short-lived bearer + rotating refresh cookie:** `config.TokenRefresh`,
  `BearerProvider.refresh()`, one identity set per run (`pipeline.run_full`). A refused
  refresh token is never re-presented; failures log their reason. Verified against a
  local rotating server; mid-scan renewal NOT yet seen to succeed live.
  Rotations persist in `<config>.session.json` (`auth/session_state.py`); a 401 on an
  in-date token no longer spends a rotation; once renewal is refused, jobs needing that
  session stop, are logged as skipped, and `run` exits 2. The scanner needs its own
  login: another client on the same session will trip reuse-detection.
- **SessionGuard:** proactive deduped renew (only if `can_refresh`, rate-limited on
  failure), cooldown after a failed revive, 429 on a health probe = alive.
  Open: outcome `ok` means "not 429/5xx/lost", so it includes 401/403; don't read it as
  proof of a live session. `test_scan_survives_rate_limiting` needs 4 consecutive 429s
  for one request to record `rate_limited`, so it is likely timing-dependent.
- **Scoring:** `identity_swap` never auto-confirms; per-caller bodies are rejected.
  Trade-off: a truly missing function-level check is now needs_validation, not confirmed.
- **Templating:** date/ISO-timestamp fragments are not object ids.
- **Progress** on stderr (`bacscan/log.py`), ~20 updates in the test phase.
- **Crawler rewrite** (`discovery/browser_crawler.py`): client-router/hash/pushState
  routes, row/tab/menu/dialog interaction, scroll + search, per-template and time budgets
  (truncation reported), GraphQL-query/declared-read POSTs, UI on a separate origin
  (`crawl_urls`), out-of-scope API origins reported. Safety: third-party writes blocked,
  redirects re-gated per hop, service workers and WebSockets contained, rate-limited.
  Open: shadow DOM, canvas UIs, drag and drop, browser-based login.

## Hardening pass (2026-11-28, branch `hardening`)
An independent critique (plan: `~/.claude/plans/i-need-you-to-starry-meerkat-of-*.md`) found the
core design sound but the surrounding code unsafe/blind/FP-prone and the validation overstated.
Remediation done, with a regression test per bug:

- **P0 safety:** cookies scoped to target host; discovery + browser crawl run through the scope
  gate + limiter; crawler sends auth only in-origin and never fires writes; mutation journal +
  `bacscan cleanup` (smoke-tested: undoes an orphaned canary); canary pre-checks the owner read.
- **P1 no silent FN:** `SessionGuard` (re-login on expiry, 429 backoff, per-identity outcome
  tally); live auth-check (expired JWT rejected); unverifiable writes → needs_validation; full
  bodies kept for harvest; read-like POST/GraphQL tested read-only; per-op GraphQL signatures;
  store bound to target (`--run`); cross-tenant admin pairs; resource-context value affinity;
  coverage ledger + `SCAN DEGRADED` banner.
- **P2 FP fixes:** structural bogus-id control; shape-aware soft-deny; markers unique vs
  control+anon; canary confirm by field-diff; **ctx-match gate** (markerless sim-match stays
  needs_validation unless the injected id was a victim-owned object of that resource — kills the
  shared/reference-data FP); strongest-verdict + affected-pairs merge.
- **P3 coverage:** mass-assign-on-create, extended path/header bypasses, sequential-id neighbour
  probe, wired full JWT tamper set. (Still TODO: BFLA-create, write-IDOR marker, BOPLA, browser
  login.)
- **P4 honesty:** structural ground truth (method+template+family); lab hardened with anti-overfit
  traps (429, >20 KB list, "Forbidden" in data, strict-schema create, read-only search POST,
  mass-assign-create vuln + owner-checked controls) and a request log; e2e now asserts **zero
  writes in read-only mode**, mutation restore, rate-limit survival, and a coverage section.
  **`tests/e2e/test_lab_api.py`: 5/5 pass (437s). `tests/unit`: 25/25.**

Base-probe safety bug found by the new e2e and fixed: the base-response probe used to fire the
endpoint's own method (writes) — now GET/read-like only.

## What this is
A scanner for **OWASP A01:2025 Broken Access Control**. User supplies credentials for N roles. The tool
crawls the app, maps the API surface, **harvests the object IDs each identity owns**, then **rebuilds**
requests so one identity targets another's objects (IDOR, horizontal/vertical privilege escalation,
mass assignment). The Python script is the *hunter*; a standalone Claude skill is the *adversarial
verifier* that grades each candidate confirmed / needs_validation / rejected. Differs from Burp Autorize
by using dynamic harvested values, not blind token-swap replay.

## Environment (verified 2026-11-27)
- Python: use **3.14** (`/opt/homebrew/bin/python3.14`). 3.15 exists but is bleeding-edge; 3.14 has wheels.
- venv at `.venv/` — activate with `. .venv/bin/activate`.
- Installed & verified: httpx[http2] 0.29, pydantic 2.14, typer 0.29, pyjwt 2.15, playwright (chromium
  headless shell v1255 downloaded), pytest.
- `uv` NOT installed. `katana` NOT installed (optional discovery source — graceful fallback required).
- Docker installed but **not running** — start it before lab/e2e work (`docker compose -f labs/...`).

## Decisions locked in (from user Q&A)
- Discovery: **hybrid** — Playwright per-role crawl (primary, gives response bodies for harvest) +
  static JS extraction + OpenAPI/HAR import. Katana optional/supplementary if installed.
- Mutations: **canary objects only** (create→attack→owner read-back→cleanup); read-only by default.
- Identities: **N roles + anonymous**, each with level (vertical) + tenant/owner (horizontal).
- Skill: **fully standalone** (own report format).
- Validation model adapted from Cloudflare security-audit-skill: 3 verdicts, boundary+result required,
  adversarial verifier, stable fingerprints, additive coverage ledger.

## Build order & status
- [x] 0. Research: Cloudflare validation rubric + open-source crawlers (katana flags). → docs/
- [x] 1. Scaffold + venv + pyproject + gitignore.
- [x] 1b. config.py (+attack_pairs), store.py (SQLite), scope.py (gate+ratelimit). Smoke-tested.
- [x] 1c. auth/ (base isolation, jwt_tools tamper, providers x7, factory, detect) + auth-check
         + CLI skeleton + docs/auth-research.md. Strip/apply isolation VERIFIED offline.
- [ ] 2. Lab apps (FastAPI lab_api, PHP lab_php) + docker-compose + ground_truth/*.yaml
- [x] 3. discovery/ (openapi, har_import, static_js, import_sources[ReconSpider/katana/gau/...], browser_crawler). graphql pending.
- [x] 4. model/ templating + values (identity-context ownership) + harvest. Solves int-id-vs-product-id collision via anon-public-context.
- [ ] 5. engine/ mutators, replay, diff, scoring (no mutations yet)
- [x] 6. canary mutation engine + CORS check DONE. graphql discovery PENDING (REST-complete). CORS collapsed to 1 site-wide finding.
         (was) canary mutation engine DONE (create->attack->owner-read-back->cleanup; self-escalation for mass-assign; destructive-delete). bypass+jwt-tamper DONE. CORS + graphql PENDING.
         LAB: 8/8 planted vulns confirmed (incl. group priv-esc, DELETE method-gap, mass-assign), 0 FP controls. Mutations deferred to 2nd pass + always-restore to avoid contamination.
- [ ] 7. report/ + SKILL.md + grading-rubric.md + install.sh
- [ ] 8. e2e tuning loop (Juice Shop + custom labs); recall/precision targets

## How to run (once built)
```
. .venv/bin/activate
bacscan auth-check -c scan.yaml
bacscan run -c scan.yaml            # discover+harvest+test+report, read-only
bacscan run -c scan.yaml --allow-mutations
```

## Feature requests from user (in-flight)
- Import pre-mapped surface from ReconSpider/katana/etc. — DONE (discovery/import_sources.py, config.discovery.import_files).
- **BloodHound-style attack-path graph viz** — PLANNED for Phase 7 reporting: `bacscan graph` emits a self-contained interactive HTML (force-directed: identities -> endpoints -> victim objects; edges colored by verdict). Build after findings exist.

## Perf notes
- Request volume gated: bypass/jwt_tamper only when attacker base-denied; header_inject only when no path/query id-slot; confirmed fingerprints skipped across pairs. Lab test ~49s at rps=50. Watch this on Juice Shop (much bigger surface) — may need per-endpoint variant caps.

## IMPORTANT robustness note
- Mutation testing can CONTAMINATE the target if a run is interrupted before restore (e.g. mass-assign leaves a user elevated). Mitigations: mutations deferred to a 2nd pass + ALWAYS-restore. But a killed run can't restore. On a real target, re-seed/restart staging after an interrupted --allow-mutations run. The lab showed this: an interrupted run left alice=admin and all boundary detection broke (0 findings) until lab restart.

## Open questions / notes for future me
- pyjwt here is 2.15; alg:none tamper probes must craft tokens manually (pyjwt blocks 'none' by default).
- Playwright `__version__` attr not exposed but import works; pin version in install.sh if needed.
- Discover probes zero-param GETs as every role (gives harvest bodies). Header-param IDOR (X-Account-Id) needs a header_inject mutator (OpenAPI header params not yet parsed).
- Keep this file updated at the end of every work session: check boxes, note blockers.
