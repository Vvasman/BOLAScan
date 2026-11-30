"""Scoring: turn comparison signals into a verdict + score + CWE.

Verdicts follow the three-state model (see docs/discovery-research.md):
  confirmed / needs_validation / rejected.

Scoring is variant-family aware because the confirming evidence differs:

  HORIZONTAL/BOLA (foreign_sub*, header_inject, param_pollution, mixed) — the
  attacker injected a VICTIM object id. Confirm when a victim-specific marker we
  did NOT inject appears, OR the attacker response equals the victim's private
  response AND is clearly different from the bogus-id control (so the id mattered)
  and from the anonymous/public response. The bogus-id control is what rejects
  self/"/me"-style endpoints that ignore the id.

  VERTICAL (identity_swap, jwt_tamper, bypass_*) — no victim id; the attacker is
  reaching above its privilege. Confirm when the attacker's LEGITIMATE path is
  denied but the variant returns privileged data (jwt_tamper/bypass), or when a
  lower-privilege attacker receives content byte-identical to a higher-privilege
  victim that anonymous cannot get (shared privileged resource).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

HORIZONTAL_FAMILY = {"foreign_sub", "foreign_sub_body", "header_inject",
                     "param_pollution", "mixed_ownership", "neighbor"}
VERTICAL_FAMILY = {"identity_swap", "jwt_tamper", "bypass_path", "bypass_verb",
                   "bypass_header", "mass_assign", "mass_assign_create"}


@dataclass
class Signals:
    variant: str
    boundary: str
    cwe: str
    attacker_status: int
    victim_status: Optional[int]
    anon_status: Optional[int]
    control_status: Optional[int]
    sim_victim: float
    sim_anon: float
    sim_control: float
    markers_found: list
    attacker_denied_body: bool
    attacker_len: int
    # markers that survived: present in attacker response AND absent from control+anon
    markers_unique: list = field(default_factory=list)
    mutating: bool = False
    mutation_confirmed: Optional[bool] = None
    # attacker's own legitimate baseline (normal token / un-bypassed path)
    self_status: Optional[int] = None
    self_denied: bool = False
    self_sim: float = 0.0           # similarity(variant, self)
    ctx_match: bool = True          # injected value's resource matched the slot


def _denied(status: Optional[int], denied_body: bool = False) -> bool:
    return (status in (401, 403)) or denied_body


def score(sig: Signals) -> tuple[str, float, str, str]:
    # ---- mutation handling (canary) — FIRST: a write's evidence is the owner
    # read-back, not the attacker's status code. An unverifiable write must stay
    # visible as needs_validation, never be silently dropped as "non-2xx".
    if sig.mutating:
        if sig.mutation_confirmed is True:
            return "confirmed", 0.9, sig.cwe, "state change verified by owner read-back"
        if sig.mutation_confirmed is False:
            return "rejected", 0.15, sig.cwe, "state change not reflected on owner read-back"
        return "needs_validation", 0.4, sig.cwe, \
            "state-changing request not verifiable: no safe canary create/read-back " \
            "lifecycle (never fired blind)"

    a2xx = 200 <= sig.attacker_status < 300
    a_denied = _denied(sig.attacker_status, sig.attacker_denied_body)

    # ---- universal hard rejects ------------------------------------------ #
    if a_denied:
        return "rejected", 0.05, sig.cwe, \
            f"attacker denied (status {sig.attacker_status}, denied_body={sig.attacker_denied_body})"
    if not a2xx:
        return "rejected", 0.08, sig.cwe, f"attacker non-2xx ({sig.attacker_status})"
    if sig.sim_anon >= 0.95 and sig.anon_status and 200 <= sig.anon_status < 300:
        return "rejected", 0.1, sig.cwe, "response identical to anonymous (public by design)"

    fam = sig.variant
    if fam in HORIZONTAL_FAMILY:
        return _score_horizontal(sig)
    return _score_vertical(sig)


def _score_horizontal(sig: Signals) -> tuple[str, float, str, str]:
    # self/me-style: injected id ignored -> attacker response == bogus-id control
    if sig.control_status is not None and sig.sim_control >= 0.9 and not sig.markers_found:
        return "rejected", 0.12, sig.cwe, \
            "response identical to bogus-id control (injected id ignored / self data)"

    if sig.markers_unique:
        return "confirmed", 0.92, sig.cwe, \
            f"victim-specific marker(s) in attacker response, absent from control/anon: " \
            f"{sig.markers_unique[:3]}"
    if sig.markers_found and not sig.markers_unique:
        # the "victim marker" also appears in the control/anon response -> shared/public
        return "rejected", 0.12, sig.cwe, \
            "candidate marker also present in bogus-id control or anon response (not victim-specific)"

    victim_ok = sig.victim_status and 200 <= sig.victim_status < 300
    distinct_control = sig.control_status is not None and sig.sim_control < 0.6
    if victim_ok and sig.sim_victim >= 0.97 and distinct_control:
        anon_denied = _denied(sig.anon_status)
        # Markerless sim match: only CONFIRM when the injected id was actually one
        # the victim owns of THIS resource type (ctx_match). Otherwise it may be
        # shared/reference data behind auth (same for every caller, differs from a
        # 404 control) — real but unproven as the victim's -> needs_validation.
        if not sig.ctx_match:
            return "needs_validation", 0.5, sig.cwe, \
                "attacker received the same object the victim gets and it differs from " \
                "a bogus-id control, but the injected id was not harvested as an object " \
                "the victim owns of this type — could be shared/reference data; confirm " \
                "it is the victim's private data"
        return ("confirmed", 0.85 if anon_denied else 0.75, sig.cwe,
                f"attacker response matches victim's private object "
                f"(sim={sig.sim_victim:.2f}) and differs from bogus-id control "
                f"(sim={sig.sim_control:.2f})")

    # authed data, victim-specificity unproven
    if sig.attacker_len > 2 and (sig.control_status is None or sig.sim_control < 0.9):
        return "needs_validation", 0.5, sig.cwe, \
            "attacker received 2xx data, but it could not be proven victim-specific " \
            "(no unique marker; not clearly distinct from control)"
    return "rejected", 0.15, sig.cwe, "injected id did not yield victim data"


def _score_vertical(sig: Signals) -> tuple[str, float, str, str]:
    has_data = sig.attacker_len > 2

    # jwt_tamper / bypass: legitimate path denied, escalated path grants data
    if sig.variant in ("jwt_tamper", "bypass_path", "bypass_verb", "bypass_header"):
        if sig.self_denied and has_data and sig.self_sim < 0.9:
            cwe = "CWE-287" if sig.variant == "jwt_tamper" else "CWE-862"
            return "confirmed", 0.88, cwe, \
                f"legitimate path denied (status {sig.self_status}) but {sig.variant} " \
                f"returned privileged data"
        if sig.self_status and 200 <= sig.self_status < 300 and sig.self_sim >= 0.95:
            return "rejected", 0.12, sig.cwe, \
                "variant returns the same data the attacker already gets legitimately"

    # identity_swap: lower-priv attacker replays its OWN legitimate request (no
    # injected id, no bypass). A 2xx means the lower-privilege role is already
    # permitted to call this endpoint — which, from response content alone, is
    # indistinguishable between a missing function-level authz check and an
    # AUTHORIZED shared resource (a shared listing, catalogue or
    # report). A real vertical escalation instead presents as a DENIED base that
    # bypass_path / jwt_tamper circumvent (handled above, with a self-denied
    # baseline as evidence); when the base is NOT denied there is no such
    # evidence. A "victim-specific marker" here is typically just the higher-
    # privilege role's own identifier appearing in a shared listing, which every
    # caller of that listing sees — so it is not proof of a crossed boundary.
    # Therefore identity_swap never auto-confirms; it raises a policy question for
    # the verifier (is the lower-privilege role authorized for this endpoint?).
    if sig.variant == "identity_swap":
        victim_ok = sig.victim_status and 200 <= sig.victim_status < 300
        anon_denied = _denied(sig.anon_status)
        if has_data and anon_denied and (sig.markers_unique or
                                         (victim_ok and sig.sim_victim >= 0.98)):
            note = (f"; the response also carries the higher-privilege role's "
                    f"identifier(s) {sig.markers_unique[:3]}, as any caller of a "
                    f"shared listing would" if sig.markers_unique else "")
            return "needs_validation", 0.55, "CWE-862", \
                "a lower-privilege identity reached this authenticated endpoint and " \
                "received content a higher-privilege role also gets" + note + \
                " — confirm the lower-privilege role is NOT authorized for this " \
                "endpoint (an authorized shared directory/report is indistinguishable " \
                "by content)"
        if victim_ok and sig.sim_victim < 0.98:
            # attacker and the higher-priv victim got DIFFERENT bodies for the same
            # request: a per-caller endpoint returning each caller's own data (the
            # attacker saw its own, not the victim's), not cross-boundary access.
            return "rejected", 0.12, sig.cwe, \
                "per-caller data: attacker's response differs from the victim's for " \
                "the same request (each caller sees their own), not cross-boundary access"

    if has_data and _denied(sig.anon_status):
        return "needs_validation", 0.45, sig.cwe, \
            "attacker received data on a non-public endpoint; privilege boundary unclear"
    return "rejected", 0.15, sig.cwe, "no privilege-escalation evidence"
