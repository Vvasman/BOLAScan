# Auth methods — how BOLAScan models, detects, refreshes, and strips each

The engine isolates identities: a captured request is reduced to non-auth headers and each identity
applies its own auth fresh (own httpx client + cookie jar). This prevents the classic Autorize
false-negative where role A's leftover cookie makes a role-B replay succeed as A.

| method | config `type` | where it lives | detect (`bacscan detect`) | refresh | strip |
|--------|--------------|----------------|---------------------------|---------|-------|
| JWT bearer | `bearer` | `Authorization: Bearer` / custom header | 3 dot-parts, header has `alg` | re-login on 401 | drop header |
| opaque bearer | `bearer` | same, no claims | bearer-shaped, not a JWT | re-login on 401 | drop header |
| session cookie | `cookie` | PHPSESSID/JSESSIONID/connect.sid/ASP.NET/laravel/sessionid | known cookie name | re-login on 401/302→login | clear jar + drop Cookie |
| CSRF (paired) | `cookie.csrf` | XSRF-TOKEN→X-XSRF-TOKEN, csrftoken→X-CSRFToken, meta, hidden _token | double-submit cookie / meta | re-sourced per session | per-session token |
| API key | `apikey` | header or `?api_key=` | known header / query names | n/a | drop header/param |
| Basic | `basic` | `Authorization: Basic` | prefix | n/a | drop header |
| OAuth2 | `oauth2` | bearer from token endpoint | configured grant | `refresh_token` grant | drop header |
| HMAC/signed | `signer` | custom signature header | opaque | n/a | `module:function` hook |

**Identity resolution / distinctness.** JWT/OAuth2 → principal from claims (`sub`/`uid`/`email`...).
Opaque/cookie/apikey → a `whoami` probe reads a marker. `auth-check` fails the scan if two roles
resolve to the same principal (cross-tests would be meaningless) or anon carries a credential.

**Expiry & re-login.** Every send watches for 401 or a 302→login and re-authenticates once, so an
expired session is never mistaken for an access denial. A 403 is treated as authorization (not
expiry) and does NOT trigger re-login.

**JWT tamper probes** (A01 token manipulation): alg:none, stripped signature, elevated-claim with
the original signature, and elevated+alg:none — reported only if the server ACCEPTS them (fails to
verify). `kid` injection chars are noted, never cracked.

Out of scope v1: NTLM, mTLS/client-certs, Kerberos/SPNEGO (the `signer` hook covers request signing).
See the engine's `docs/auth-research.md` for implementation detail.
