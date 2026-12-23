# Results

## Offline checks (token store vs mock GitHub), stamp befabd3387663e90

36 of 36 checks pass.

| Check | Pass | Detail |
|---|---|---|
| user A reads own private repo | yes | `{"status":200}` |
| user A cannot see user B private repo (404) | yes | `{"status":404}` |
| user B reads own private repo | yes | `{"status":200}` |
| stored login matches consenting GitHub user | yes |  |
| row copied to another user fails to decrypt (AAD) | yes | `{"error":"Unsupported state or unable to authenticate data"}` |
| no plaintext ghu_/ghr_ token in the database row (decrypted row does have one) | yes |  |
| replayed OAuth state is rejected | yes | `{"error":"unknown, reused or expired state"}` |
| code without PKCE verifier is refused | yes |  |
| expired token refreshed transparently | yes | `{"status":200,"refreshes":1,"first_call_ms":130.74}` |
| refresh token rotated on refresh | yes |  |
| without single-flight the race breaks calls (expected failure mode) | yes | `{"single_flight":false,"ok_calls":1,"failed_calls":9,"refresh_requests":10,"bad_refresh":9,"user_still_authorized":false}` |
| single-flight refresh: 10/10 calls succeed, 1 refresh | yes | `{"single_flight":true,"ok_calls":10,"failed_calls":0,"refresh_requests":1,"bad_refresh":0,"user_still_authorized":true}` |
| two replicas, in-process single-flight only: race still breaks calls (expected failure mode) | yes | `{"ok_calls":5,"failed_calls":5,"refresh_requests":2,"bad_refresh":1,"user_still_authorized":false}` |
| revoke A: grant deleted upstream (204) | yes | `{"revoked":true,"status":204,"refreshed":false}` |
| revoke A: next A call asks for authorization | yes | `{"reason":"no token"}` |
| revoke A: old A token is dead at the provider (401) | yes | `{"status":401}` |
| revoke A: B still works | yes |  |
| external revoke: first call gets 401 and turns into an auth prompt | yes | `{"reason":"token rejected by GitHub (401)"}` |
| app: /ts/start without a session is refused (401) | yes |  |
| app: /login with an unknown user is refused (400) | yes |  |
| app: session cookie is a random server-side id, no user input in Set-Cookie | yes |  |
| login CSRF: attacker callback in victim browser is refused before code exchange | yes | `{"status":400,"token_requests":0}` |
| login CSRF: refused even while the victim has its own flow open | yes |  |
| callback with the right binding but another session user is refused | yes | `{"error":"state belongs to another user"}` |
| app: the same browser completes its own flow | yes | `{"status":200}` |
| arcade verify: session without a started flow is refused before confirmUser | yes |  |
| arcade verify: flow started by another session is refused | yes | `{"status":403}` |
| arcade verify: own flow is confirmed for the session user | yes |  |
| grant endpoint refuses an expired token (404), so revoke must refresh first | yes |  |
| revoke with an expired token: refresh, then 204, then row deleted | yes | `{"revoked":true,"status":204,"refreshed":true}` |
| grant endpoint 500: revoke throws RevocationPending and keeps the row marked pending | yes | `{"error":"user app-user-a: revocation pending (grant endpoint returned 500)"}` |
| pending stays set after the refresh done inside revoke | yes |  |
| the not-yet-revoked token still works upstream (why deleting the row would fail open) | yes |  |
| tool calls are blocked while revocation is pending | yes |  |
| retry after the outage: 204, row deleted, token dead upstream | yes | `{"revoked":true,"status":204,"refreshed":false}` |
| a new consent replaces a pending row | yes |  |

## Token store cost per call, no refresh (Cortex-A72, 4 cores, Node v24.24.0), stamp e2c7cea92d10d0c8

| Path | n | median µs (95% CI) | p95 µs (95% CI) |
|---|---|---|---|
| in-memory map | 5000 | 4.1 (4.1 to 4.1) | 6.6 (6.3 to 6.9) |
| token store (sqlite + decrypt) | 5000 | 338.6 (337.0 to 340.3) | 499.7 (488.7 to 509.8) |
