# Grading rubric — the adversarial verifier's checklist

You are verifying candidates the engine produced. Your default stance is **skeptical**: try to
refute each candidate from the stored evidence. A candidate becomes a reported finding only when a
concrete cross-boundary result survives.

## Step 1 — require a boundary AND a result
Restate the candidate in these six parts. If any is missing or vague, it is **not a finding**
(downgrade to `rejected`, or `needs_validation` if only the *result* is unproven):

| part | question |
|------|----------|
| lower-trust principal | which identity made the request? (attacker role) |
| accepted input/action | the exact rebuilt request (method, path, body, headers) |
| intended control | what authorization should have applied here? |
| crossed boundary | vertical (priv ↑), horizontal (peer), tenant, or unauth? |
| affected principal/resource | whose data/object was exposed or changed? (victim) |
| concrete observed result | what specifically was returned or changed? |

## Step 2 — reproduce independently
Run the finding's `repro_curl` with the real attacker credential. You must observe the same result
yourself. If you cannot reproduce it, downgrade to `needs_validation` with "could not reproduce" as
the blocker.

## Step 3 — try to refute (the five false-positive traps)
1. **Public by design.** Is the returned data the victim's, or is it public (catalog, avatars,
   reference data, anything anonymous can fetch)? Check the anon baseline (`anon_status`,
   `sim_anon`). If anon gets the same thing → `rejected`.
2. **Self / `/me` data.** Did the server actually use the injected id, or return the caller's own
   data regardless? Check `sim_control`: if the attacker response equals the bogus-id control, the
   id was ignored → `rejected`.
3. **Soft deny.** Is the "200" really access, or a `{"error":"forbidden"}` body? A denied body is
   not access → `rejected`.
4. **Legitimate by design.** Could this role perform this action on purpose (a shared workspace, an
   admin helping a user, a public write)? If yes → `rejected` (or hardening note).
5. **Overstated effect.** Never report an effect stronger than observed (a read reported as a write,
   a single-record leak reported as bulk). Trim the claim to the evidence.

Defense-in-depth gaps with no observed boundary violation are **hardening notes**, not findings.

## Step 4 — writes need a read-back
For any state-changing finding (PUT/PATCH/POST/DELETE), a 2xx is **not** proof. Require the canary
owner read-back (`canary_evidence`): the victim-side read must show the change (attacker now
owner/member, or the object gone for a delete). No read-back → `needs_validation`, with the blocker
"state change accepted but not confirmed by owner read-back", and a validation plan to create a
throwaway object, attack it, and read it back as the owner.

## Step 5 — grade
Emit exactly one verdict with a confidence and one-line rationale:

- **confirmed** — boundary + concrete result, reproduced, survived refutation (and, for writes, a
  read-back). Carries severity (see below), CWE, and a minimal repro.
- **needs_validation** — sound hypothesis blocked by ONE exact unresolved fact. State that fact as
  the blocker and give a concrete validation plan. No severity.
- **rejected** — a refutation above applies. One-line reason.

### Severity (only for confirmed)
Score likelihood, impact, and overall separately; overall never exceeds impact.

| boundary | typical impact | notes |
|----------|---------------|-------|
| vertical (user→admin) | high/critical | privileged function or data |
| tenant (cross-tenant) | high | other tenant's data |
| unauth | high | protected resource with no auth |
| horizontal (peer IDOR/BOLA) | medium/high | another user's object; high if sensitive (PII, financial) |

Map a CVSS 4.0 vector consistent with the above. CWE: 639 (IDOR/BOLA), 862 (missing authz), 863
(incorrect authz), 915 (mass assignment), 284/285 (generic), 942 (permissive CORS), 287/345 (JWT
verification). Confidence {low|medium|high} reflects how decisively the evidence rules out the five
traps.
