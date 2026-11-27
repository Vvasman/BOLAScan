# Discovery & validation research (informs design)

## Open-source crawlers studied
Sources: ProjectDiscovery katana README; thunderbit katana review; scrapfly "scrape hidden APIs".

**Key finding:** katana's `-jc` (static JS parse, no browser) and `-headless` find *different* endpoints;
no single mode covers both. → Our hybrid design (static JS extraction + headless Playwright crawl +
OpenAPI/HAR import, then merge & dedupe) is the right call.

### Katana as an OPTIONAL supplementary source (`discovery/katana_src.py`)
Shell out only if `shutil.which("katana")`; otherwise skip silently. Useful invocation:
```
katana -u <target> -jsonl -jc -jsl -hl -xhr -fx -aff \
       -fs fqdn -cos '<deny-regex>' -rl <rate> -c <conc> -d <depth> -H headers.txt
```
Relevant flags (verbatim-ish from README help block):
- `-j/-jsonl` jsonl output; `-jc/-js-crawl` JS endpoint parsing; `-jsl/-jsluice` deeper JS (memory heavy)
- `-hl/-headless` hybrid headless crawl; `-xhr/-xhr-extraction` records xhr url+method; `-fx` extracts
  form/input/textarea/select; `-aff` auto form fill
- `-H` custom header/cookie (also file); `-al user:pass` headless auto-login; `-rf flow.json` replay a
  Chrome DevTools Recorder flow (headless only) — step actions: navigate/fill/click/wait/press/submit
- scope: `-fs {dn,rdn,fqdn}` (fqdn pins one host); `-cos` out-of-scope *crawl* regex (applies to crawler,
  not just output, e.g. `-cos logout`); `-d` depth (default 3)
- rate: `-c` concurrency, `-p` parallelism, `-rl` rate-limit, `-rd` delay, `-hrl` host-rate-limit
- fields: `-f/-field` {url,path,qurl,qpath,key,value,kv,dir,...}; `-sf` store-field per host
JSONL record (partial, from README): top-level `timestamp`, `request`, `response{...,knowledgebase}`.
Full field list via `katana -lof`. NOTE: katana output is URL-centric and does NOT give us response
bodies — so it can enrich the endpoint table but cannot feed the ownership harvest. Playwright crawler
stays primary because the harvest needs response bodies.

## Validation rubric — adapted from Cloudflare security-audit-skill
Source: github.com/cloudflare/security-audit-skill (skills/security-audit/{SKILL,HUNTING,VALIDATION-AND-REPORTING}.md,
report-schema.json). Theirs is STATIC source analysis; we are DYNAMIC. We borrow the *discipline*:

### Three verdicts (not a fuzzy probability)
- **confirmed** — complete cross-boundary path AND a bounded concrete observed result. Only these get severity.
- **needs_validation** — sound hypothesis blocked by ONE exact unresolved fact; carries `blockers[]` +
  `validation_plan`; never severity. NOT a parking spot for low-confidence confirms.
- **rejected** — source/behavior/a visible control/missing impact/impossible prerequisite refutes it.

### "Require a boundary and result" — every finding must name:
lower-trust principal · accepted input/action · intended control · crossed boundary · affected
principal/resource · concrete observed result. Missing any → not a finding.

### Anti-patterns (engine pre-filters these to `rejected`/hardening-note)
- defense-in-depth gap with no reachable boundary violation = hardening note, not a finding
- intended same-principal authority / self-impact is not cross-boundary (our `/me`-style control)
- never report an effect stronger than what was observed
- "denied-in-200" bodies (`{"error":"forbidden"}` at HTTP 200) are NOT access

### Adversarial verifier
The finder may not verify its own candidate. The verifier tries to REFUTE from stored evidence.
→ Our split: Python script = hunter; Claude skill = independent adversarial verifier.

### Fingerprints & additive runs
Stable fingerprint keyed to ROOT CAUSE (endpoint template + param slot + boundary type), not token/run,
so it survives verdict changes. `coverage-ledger.json`: re-runs carry forward unchanged `confirmed`,
re-open `needs_validation`, suppress only exact-unchanged `rejected`. Dedupe by fingerprint then root
cause (one cause via many entry paths = one finding, strongest trace).

### Severity
Separate `likelihood`, `impact`, `overall_severity` (overall never exceeds impact) + `confidence` {low,med,high}.
Reported stat from their blog: a single run found ~half of what repeated runs found in total → design for re-runs.

### Schema field names we mirror (for interop)
confirmed: verdict, fingerprint, title, description, root_cause, intended_behavior, trace[], evidence[],
conditions[], execution{attacker_perspective,payloads,instructions,observed_result}, remediation, severity, confidence.
needs_validation: ...claimed_root_cause, blockers[], validation_plan{local?,deployment?}.
rejected: ...claimed_root_cause, reason.
