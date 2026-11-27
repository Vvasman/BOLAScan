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
   substitution, mixed-ownership composition (victim container + attacker principal), header
   injection, parameter pollution, mass assignment, JWT tamper, and path bypass. Writes are
   confirmed by a **canary** (create → attack → owner read-back → cleanup), never fired blind.
5. **grade** — each candidate is `confirmed` / `needs_validation` / `rejected` with a concrete
   boundary-and-result and a reproducing curl. The companion Claude skill re-verifies adversarially.

## Validated against
- **Custom lab** (`labs/lab_api`, FastAPI): 9/9 planted vulns confirmed, 0/8 negative controls
  flagged — enforced by `tests/e2e`.
- **OWASP Juice Shop**: finds the Basket IDOR (`/rest/basket/{id}`), user/feedback/basket-item
  IDORs, and unprotected listings, on a read-only pass.

## Key design choices
- **Identity isolation** — a captured request is stripped of ALL auth before the next identity's
  is applied (fixing the classic Autorize false-negative where a leftover cookie succeeds as the
  old user).
- **Three-verdict grading** adapted from Cloudflare's security-audit-skill: `needs_validation`
  means one exact unresolved fact, not "low confidence".
- **Safe by default** — read-only unless `--allow-mutations`; writes use canary objects with an
  owner read-back; a scope gate blocks out-of-origin and destructive paths.
