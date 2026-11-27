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
python3.14 -m venv .venv && . .venv/bin/activate
pip install -e .
python -m playwright install chromium
bacscan auth-check -c scan.yaml
bacscan run -c scan.yaml                 # read-only
bacscan run -c scan.yaml --allow-mutations
```
