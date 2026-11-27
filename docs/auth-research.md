# Auth methods R&D (A01:2025 scanner)

For each method the scanner must answer four questions. The hardest is **strip**:
if role A's credential leaks into a role-B replay, the request still succeeds as A
and the tool wrongly concludes "no access-control issue" — the classic Autorize
false-negative. Isolation is enforced in `auth/base.py`: a captured request is
reduced to safe (non-auth) headers via `Request.safe_headers()`, each Identity owns
its own httpx client + cookie jar, and auth is applied fresh at send time.

| Method | Where it lives | Detect | Refresh | Strip |
|---|---|---|---|---|
| **JWT (bearer)** | `Authorization: Bearer`, custom header, or cookie | 3 dot-parts, header has `alg` (`jwt_tools.looks_like_jwt`) | track `exp`; re-login recipe | drop Authorization + custom header |
| **Opaque bearer** | same as JWT but no claims | not a JWT, but bearer-shaped | 401 → re-login | drop Authorization |
| **Session cookie** | `PHPSESSID`/`JSESSIONID`/`connect.sid`/`ASP.NET_SessionId`/`laravel_session`/`sessionid`/... | cookie name in known set (`detect.COOKIE_SESSION_NAMES`) | 401 or 302→login → re-login | clear cookie jar + drop Cookie header |
| **CSRF (paired)** | `XSRF-TOKEN`→`X-XSRF-TOKEN`, `csrftoken`→`X-CSRFToken`, hidden `_token`, `<meta csrf-token>` | double-submit cookie present / meta tag | re-read on each session | token is per-session, re-sourced on refresh |
| **API key** | header (`X-API-Key`...) or `?api_key=` | known header names / query param | n/a (static) | drop header or query param |
| **Basic/Digest** | `Authorization: Basic` | prefix | n/a | drop Authorization |
| **OAuth2** | bearer from token endpoint | configured grant | `refresh_token` grant, else re-fetch | drop Authorization |
| **HMAC / signed** | custom signature header | — (opaque) | — | `signer:` plugin hook (`module:function`) |

**Out of scope v1 (documented):** NTLM, mTLS/client-certs, SPNEGO/Kerberos. These
need transport-level handling; the `signer` hook covers request-signing schemes.

## Identity resolution & the distinctness check (`authcheck.py`)
- **JWT/OAuth2:** principal = first present of `sub,user_id,uid,id,email,...` from claims
  (offline, no request).
- **Opaque/cookie/apikey:** no claims → probe a configured `whoami` path and read a
  marker (configurable json path, else `id`/`email`/`username`/`sub`, else a hash of body).
- `auth-check` fails the scan if (a) an authed role isn't actually logged in, or (b) two
  roles resolve to the **same** principal (cross-tests would be meaningless), and it
  confirms anon has no credential.

## Expiry & re-login (`Identity.send`)
Every send watches for session death: 401, or 302/303 redirecting to `*login*`/`*signin*`.
On expiry for a non-anon identity we call `provider.refresh()` (OAuth refresh grant, or
re-run the login flow), reset readiness, and retry **once** — so a session that merely
expired is never mistaken for an access denial. A 403 is treated as *authz*, not expiry
(we do NOT re-login on 403), to avoid masking a real "allowed-but-forbidden" signal.

## JWT tamper probes (A01 token manipulation) — `jwt_tools.all_tamper_variants`
Reported only if the server **accepts** a tampered token (i.e. fails to verify):
`alg:none`, stripped signature, elevated privilege claim keeping the original signature,
and elevated-claims + alg:none combined. `kid` header with injection-prone chars is
reported as a note (we never crack keys).
