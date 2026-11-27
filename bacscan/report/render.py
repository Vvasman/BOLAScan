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


def _curl(detail: dict) -> str:
    s = detail.get("sample", {})
    method = s.get("method", "GET")
    url = s.get("url", "")
    parts = ["curl", "-sS", "-X", method]
    for k, v in (s.get("headers") or {}).items():
        parts += ["-H", f"{k}: {v}"]
    parts += ["-H", "Authorization: Bearer <TOKEN:attacker>"]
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


def collect(min_score: float = 0.0) -> dict:
    store = Store.latest()
    target = store.get_meta("target") or ""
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
            "repro_curl": _curl(detail),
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
    return {"target": target, "counts": counts, "findings": findings}


def render_report(fmt: str = "md", min_score: float = 0.0) -> str:
    data = collect(min_score)
    if fmt == "json":
        return json.dumps(data, indent=2)
    return _markdown(data)


def _markdown(data: dict) -> str:
    out = [f"# BOLAScan — Broken Access Control findings", ""]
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
    return "\n".join(out)
