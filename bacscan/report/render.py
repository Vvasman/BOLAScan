"""Render findings from the run store as Markdown or JSON.

The JSON matches skill/bac-scanner references schema; the Markdown is the
human/agent-facing summary. Both carry the boundary-and-result structure and a
reproducing curl for each confirmed finding. Tokens are never emitted (the store
already redacts auth); repro curls use a <TOKEN:role> placeholder.
"""
from __future__ import annotations

import json
import shlex
from typing import Any, Optional

from ..store import Store

SEVERITY_BY_BOUNDARY = {
    "vertical": ("high", "Low-privilege principal reaches higher-privilege function/data."),
    "tenant": ("high", "Cross-tenant access to another tenant's object."),
    "horizontal": ("medium", "Peer user reaches another user's object (IDOR/BOLA)."),
    "unauth": ("high", "Unauthenticated access to a protected resource."),
}


def _auth_hint(attacker: str, variant: str, auth_types: dict) -> list[str]:
    """A credential placeholder matching the attacker role's actual auth scheme."""
    if variant == "jwt_tamper":
        return ["-H", f"Authorization: Bearer <FORGED-JWT:{attacker}>  # see evidence.forged_token"]
    t = auth_types.get(attacker, "bearer")
    if t == "cookie":
        return ["-H", f"Cookie: <SESSION:{attacker}>"]
    if t == "apikey":
        return ["-H", f"X-API-Key: <APIKEY:{attacker}>"]
    if t == "basic":
        return ["-H", f"Authorization: Basic <BASIC:{attacker}>"]
    if t == "anon":
        return []
    return ["-H", f"Authorization: Bearer <TOKEN:{attacker}>"]


def _curl(detail: dict, attacker: str, variant: str, auth_types: dict) -> str:
    s = detail.get("sample", {})
    method = s.get("method", "GET")
    url = s.get("url", "")
    parts = ["curl", "-sS", "-X", method]
    for k, v in (s.get("headers") or {}).items():
        parts += ["-H", f"{k}: {v}"]
    parts += _auth_hint(attacker, variant, auth_types)
    if s.get("body") is not None:
        parts += ["-H", "Content-Type: application/json", "--data",
                  json.dumps(s["body"])]
    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)


def _severity(boundary: str, verdict: str) -> dict:
    sev, why = SEVERITY_BY_BOUNDARY.get(boundary, ("medium", ""))
    if verdict != "confirmed":
        return {}
    return {"likelihood": "high", "impact": sev, "overall_severity": sev, "reason": why}


def collect(min_score: float = 0.0, target: str = None) -> dict:
    store = Store.latest(target=target)
    target = store.get_meta("target") or ""
    auth_types = {r["name"]: (r["auth_type"] or "bearer") for r in store.roles()}
    rows = store.db.execute(
        "SELECT * FROM findings WHERE score >= ? ORDER BY "
        "CASE verdict WHEN 'confirmed' THEN 0 WHEN 'needs_validation' THEN 1 ELSE 2 END, "
        "score DESC", (min_score,)).fetchall()
    findings = []
    for r in rows:
        detail = json.loads(r["detail"] or "{}")
        item: dict[str, Any] = {
            "verdict": r["verdict"],
            "fingerprint": r["fingerprint"],
            "title": r["title"],
            "cwe": r["cwe"],
            "boundary": r["boundary"],
            "score": round(r["score"], 3),
            "attacker_role": r["attacker"],
            "victim_role": r["victim"],
            "boundary_and_result": {
                "lower_trust_principal": detail.get("boundary_principal"),
                "intended_control": detail.get("intended_control"),
                "crossed_boundary": detail.get("crossed_boundary"),
                "affected": detail.get("affected"),
                "observed_result": detail.get("observed_result"),
            },
            "evidence": {
                "attacker_status": detail.get("attacker_status"),
                "victim_status": detail.get("victim_status"),
                "anon_status": detail.get("anon_status"),
                "control_status": detail.get("control_status"),
                "sim_victim": detail.get("sim_victim"),
                "sim_control": detail.get("sim_control"),
                "markers": detail.get("markers"),
            },
            "repro_curl": _curl(detail, r["attacker"], detail.get("variant", ""), auth_types),
            "affected_pairs": detail.get("affected_pairs", []),
            "restore_failed": detail.get("restore_failed", False),
        }
        if r["verdict"] == "confirmed":
            item["severity"] = _severity(r["boundary"], r["verdict"])
        elif r["verdict"] == "needs_validation":
            item["blockers"] = [detail.get("observed_result", "victim-specificity unproven")]
            item["validation_plan"] = {
                "local": "Reproduce the repro_curl as the attacker, then confirm the "
                         "returned data belongs to the victim (unique field) and is not "
                         "public/self data; for writes, confirm via an owner read-back."
            }
        findings.append(item)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["verdict"]] = counts.get(f["verdict"], 0) + 1
    return {"target": target, "counts": counts, "findings": findings,
            "coverage": _coverage(store), "health": _health(store)}


def _coverage(store) -> dict:
    rows = store.db.execute(
        "SELECT status, COUNT(*) n FROM coverage GROUP BY status").fetchall()
    by_status = {r["status"]: r["n"] for r in rows}
    reasons = store.db.execute(
        "SELECT reason, COUNT(*) n FROM coverage WHERE status='skipped' "
        "GROUP BY reason ORDER BY n DESC LIMIT 10").fetchall()
    eps = store.db.execute("SELECT COUNT(DISTINCT template) n FROM endpoints").fetchone()["n"]
    tested_eps = store.db.execute(
        "SELECT COUNT(DISTINCT endpoint) n FROM coverage WHERE status='tested'").fetchone()["n"]
    return {"by_status": by_status, "skip_reasons": {r["reason"]: r["n"] for r in reasons},
            "endpoints_total": eps, "endpoints_tested": tested_eps,
            "harvest_parse_failures": int(store.get_meta("harvest_parse_failures") or 0)}


def _health(store) -> dict:
    rows = store.db.execute("SELECT role, outcome, n FROM outcomes").fetchall()
    out: dict = {}
    for r in rows:
        out.setdefault(r["role"], {})[r["outcome"]] = r["n"]
    degraded = store.get_meta("degraded") == "1"
    pending = len(store.mutations(("pending", "failed")))
    return {"outcomes": out, "degraded": degraded, "pending_mutations": pending}


def render_report(fmt: str = "md", min_score: float = 0.0, target: str = None) -> str:
    data = collect(min_score, target=target)
    if fmt == "json":
        return json.dumps(data, indent=2)
    return _markdown(data)


def _markdown(data: dict) -> str:
    out = [f"# BOLAScan — Broken Access Control findings", ""]
    h = data.get("health", {})
    if h.get("degraded"):
        out.append("> ⚠️  **SCAN DEGRADED** — at least one identity's session was lost "
                   "mid-scan (see Coverage). Absence of findings is NOT reliable; re-run.")
        out.append("")
    if h.get("pending_mutations"):
        out.append(f"> ⚠️  **{h['pending_mutations']} unrestored mutation(s)** — run "
                   "`bacscan cleanup` and verify target state.")
        out.append("")
    out.append(f"**Target:** {data['target']}  ")
    c = data["counts"]
    out.append(f"**Summary:** {c.get('confirmed',0)} confirmed · "
               f"{c.get('needs_validation',0)} needs-validation · "
               f"{c.get('rejected',0)} rejected")
    out.append("")
    out.append("> The script is the *hunter*; verdicts below are candidates. Re-run each "
               "confirmed/needs-validation item through the bac-scanner skill's adversarial "
               "verifier before reporting.")
    out.append("")
    order = {"confirmed": 0, "needs_validation": 1, "rejected": 2}
    cur = None
    for f in sorted(data["findings"], key=lambda x: order.get(x["verdict"], 9)):
        if f["verdict"] != cur:
            cur = f["verdict"]
            out.append(f"\n## {cur.upper().replace('_',' ')}\n")
        br = f["boundary_and_result"]
        out.append(f"### {f['title']}")
        out.append(f"`{f['fingerprint']}` · {f['cwe']} · boundary: **{f['boundary']}** · score {f['score']}")
        if f.get("severity"):
            sv = f["severity"]
            out.append(f"**Severity:** {sv.get('overall_severity')} "
                       f"(likelihood {sv.get('likelihood')}, impact {sv.get('impact')})")
        out.append("")
        out.append(f"- **Lower-trust principal:** {br['lower_trust_principal']}")
        out.append(f"- **Intended control:** {br['intended_control']}")
        out.append(f"- **Crossed boundary:** {br['crossed_boundary']} → **affected:** {br['affected']}")
        out.append(f"- **Observed result:** {br['observed_result']}")
        ev = f["evidence"]
        out.append(f"- **Evidence:** attacker={ev['attacker_status']} victim={ev['victim_status']} "
                   f"anon={ev['anon_status']} control={ev['control_status']} "
                   f"sim_victim={ev['sim_victim']} sim_control={ev['sim_control']} "
                   f"markers={ev['markers']}")
        if f.get("blockers"):
            out.append(f"- **Blockers:** {f['blockers']}")
            out.append(f"- **Validation plan:** {f['validation_plan']['local']}")
        out.append(f"\n```bash\n{f['repro_curl']}\n```\n")
    if not data["findings"]:
        out.append("\n_No candidates at or above the score threshold._")
    cov = data.get("coverage", {})
    if cov:
        out.append("\n## Coverage\n")
        bs = cov.get("by_status", {})
        out.append(f"- Endpoints tested: **{cov.get('endpoints_tested',0)}** of "
                   f"{cov.get('endpoints_total',0)}")
        out.append(f"- Variants: tested={bs.get('tested',0)} · skipped={bs.get('skipped',0)} "
                   f"· error={bs.get('error',0)}")
        if cov.get("harvest_parse_failures"):
            out.append(f"- ⚠️  {cov['harvest_parse_failures']} response(s) could not be parsed "
                       "during harvest (ids possibly missed)")
        if cov.get("skip_reasons"):
            out.append("- Top skip reasons:")
            for reason, n in cov["skip_reasons"].items():
                out.append(f"    - {reason} ×{n}")
        oc = h.get("outcomes", {})
        if oc:
            out.append("- Per-identity request outcomes:")
            for role, counts in oc.items():
                out.append(f"    - {role}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    return "\n".join(out)
