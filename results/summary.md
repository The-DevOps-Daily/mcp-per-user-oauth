# Results

## Offline checks (token store vs mock GitHub), stamp 00d7c786d82b9226

18 of 18 checks pass.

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
| expired token refreshed transparently | yes | `{"status":200,"refreshes":1,"first_call_ms":199.18}` |
| refresh token rotated on refresh | yes |  |
| without single-flight the race breaks calls (expected failure mode) | yes | `{"single_flight":false,"ok_calls":1,"failed_calls":9,"refresh_requests":10,"bad_refresh":9,"user_still_authorized":false}` |
| single-flight refresh: 10/10 calls succeed, 1 refresh | yes | `{"single_flight":true,"ok_calls":10,"failed_calls":0,"refresh_requests":1,"bad_refresh":0,"user_still_authorized":true}` |
| two replicas, in-process single-flight only: race still breaks calls (expected failure mode) | yes | `{"ok_calls":5,"failed_calls":5,"refresh_requests":2,"bad_refresh":1,"user_still_authorized":false}` |
| revoke A: grant deleted upstream (204) | yes | `{"revoked":true,"status":204}` |
| revoke A: next A call asks for authorization | yes | `{"reason":"no token"}` |
| revoke A: old A token is dead at the provider (401) | yes | `{"status":401}` |
| revoke A: B still works | yes |  |
| external revoke: first call gets 401 and turns into an auth prompt | yes | `{"reason":"token rejected by GitHub (401)"}` |

## Token store cost per call, no refresh (Cortex-A72, 4 cores, Node v24.24.0), stamp b26b825c16a31ee2

| Path | n | median µs (95% CI) | p95 µs (95% CI) |
|---|---|---|---|
| in-memory map | 5000 | 4.1 (4.1 to 4.1) | 7.4 (7.0 to 8.0) |
| token store (sqlite + decrypt) | 5000 | 403.3 (398.9 to 408.4) | 1341.0 (1205.6 to 1513.6) |
