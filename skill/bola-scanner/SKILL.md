---
name: bola-scanner
description: >-
  Authorized scan for OWASP A01:2025 Broken Access Control / BOLA (IDOR) on a web app for which
  the user supplies credentials for two or more roles. Invoke when the user says something like
  "scan X for broken access control / IDOR / BOLA", "check these endpoints for authorization
  flaws with these tokens", pastes a staging URL plus two or more tokens/logins and asks for an
  access-control pass, or runs /bola-scanner. Drives the BOLAScan engine (crawl, map the API
  surface, harvest each identity's object ids, rebuild cross-identity requests) and then acts as
  an INDEPENDENT ADVERSARIAL VERIFIER that grades each candidate confirmed / needs_validation /
  rejected. Scope is the web app only, on staging / systems the user is authorized to test.
---

# BOLAScan — Broken Access Control verifier

You run the BOLAScan Python engine, then **verify** what it found. The engine is the *hunter*; you
are an **independent adversarial verifier**. You did not produce the candidates and your job is to
**refute** each one from the stored request/response evidence, not to rubber-stamp it. A candidate is
reported as a real finding only if a concrete cross-boundary result survives your scrutiny.

This is authorized testing: proceed only against staging or systems the user is permitted to test,
and never exfiltrate real user data. State the environment and role labels back to the user before
starting.

## 0. Preconditions
- The engine lives in this repo; run it from the project venv:
  `BOLA=/path/to/BOLAScan; source $BOLA/.venv/bin/activate` (or `$BOLA/.venv/bin/bolascan ...` / `bacscan`).
- You need: the target URL(s) and credentials/tokens for **≥2 identities** (ideally different
  privilege levels and/or tenants). Add an anonymous identity explicitly as a role with no `auth:`
  block (see the example config) so public-vs-private baselines work.

## 1. Build the scan config
Write `scan.yaml` (see `references/scan.example.yaml`). One `roles:` entry per identity with its
`level` (vertical axis) and `tenant` (horizontal axis). If the user pasted a raw request or curl
instead of a clean token, detect the auth block first:
```
bacscan detect "<pasted curl or raw request>"
```
Model each role's auth with the matching provider (bearer/cookie/apikey/basic/oauth2/login_flow).
Prefer `login_flow` when tokens expire, so the engine can re-authenticate mid-scan.

## 2. Run the pipeline
```
bacscan auth-check -c scan.yaml      # MUST pass: every role authenticates (live), is distinct, anon is anon
bacscan discover   -c scan.yaml      # crawl + OpenAPI/HAR/import + static JS  (per role)
bacscan harvest    -c scan.yaml      # ValueGraph: which object ids each identity owns
bacscan test       -c scan.yaml      # rebuild cross-identity requests, score candidates
#   add --allow-mutations to test write endpoints via the safe (journalled) canary engine
bacscan report     -c scan.yaml --format md --min-score 0.3
bacscan show  <fingerprint> -c scan.yaml   # dump stored evidence for one finding (for your refutation)
bacscan cleanup -c scan.yaml         # undo any mutations left over from an INTERRUPTED --allow-mutations run
```
If `auth-check` reports two roles resolving to the same principal, STOP and fix the config — cross
tests between them are meaningless. auth-check now does a **live** check (an expired JWT that only
decodes offline is rejected). Read the report's **Coverage** section: a `SCAN DEGRADED` banner or a
high `rate_limited`/`auth_lost` tally means absence of findings is unreliable — fix sessions and
re-run. If `--allow-mutations` was interrupted (killed mid-run), run `bacscan cleanup` and confirm
the target state before trusting results.

You may import pre-mapped surface (ReconSpider / katana / gau / waybackurls / Burp / ZAP) by listing
files under `discovery.import_files` — the engine autodetects the format.

## 3. Verify each candidate (the core of your job)
For every `confirmed` and `needs_validation` finding, work through
`references/grading-rubric.md`. In short, for each candidate:

1. **Boundary and result.** Restate it: lower-trust principal · the request · the intended control ·
   the crossed boundary (vertical/horizontal/tenant/unauth) · the affected principal/resource · the
   concrete observed result. If any part is missing, it is not a finding.
2. **Reproduce.** Re-send the finding's `repro_curl` as the attacker (substitute the real attacker
   token). Confirm you independently observe the same result.
3. **Try to refute it.** Ask:
   - Is the returned data actually the victim's, or **public by design** (catalog, avatars, shared
     reference data)? This is the #1 false positive.
   - Is this really a *different* principal's data, or the attacker's **own/self** data returned
     regardless of the id (a `/me`-style endpoint)?
   - Is the "200" actually a **soft deny** (`{"error":"forbidden"}` body)? Not access.
   - Could this role **legitimately** perform this action by design?
   - For a **write/mutation**, is there a canary owner read-back proving the state actually changed?
     A bare 2xx is not proof → keep it `needs_validation`.
4. **Grade.** Output the verdict you can defend: `confirmed` / `needs_validation` / `rejected`, with a
   `confidence` {low|medium|high} and one-line rationale. Only `confirmed` carries severity.

Treat defense-in-depth gaps with no observed boundary violation as hardening notes, not findings.
Never report an effect stronger than what was actually observed.

## 4. Output
Emit `findings/<app-slug>/report.md` and `findings/<app-slug>/findings.json`
(schema: `references/findings.schema.json`). For a visual attack-path map:
```
bacscan graph -o findings/<app-slug>/attack-paths.html
```
Give the user: the confirmed findings (with severity, CWE, CVSS-style rationale, and a minimal
repro), the needs-validation items with their exact blocker, and a one-line note on what you
rejected and why. Keep all evidence local; never post target data to an external service.

## Reference files
- `references/auth-methods.md` — how each auth method is modelled, detected, refreshed, and stripped.
- `references/grading-rubric.md` — the full verification rubric and verdict gates.
- `references/scan.example.yaml` — a multi-role config template.
- `references/findings.schema.json` — the output schema.
