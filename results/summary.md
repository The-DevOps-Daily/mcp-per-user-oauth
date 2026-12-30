# Results

## Offline checks (token store vs mock GitHub), stamp ad8e1b8296074854

42 of 42 checks pass.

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
| expired token refreshed transparently | yes | `{"status":200,"refreshes":1,"first_call_ms":37.76}` |
| refresh token rotated on refresh | yes |  |
| without single-flight the race breaks calls (expected failure mode) | yes | `{"single_flight":false,"ok_calls":1,"failed_calls":9,"refresh_requests":10,"bad_refresh":9,"user_still_authorized":true,"unexpected":[]}` |
| single-flight refresh: 10/10 calls succeed, 1 refresh | yes | `{"single_flight":true,"ok_calls":10,"failed_calls":0,"refresh_requests":1,"bad_refresh":0,"user_still_authorized":true,"unexpected":[]}` |
| two replicas, in-process single-flight only: race still breaks calls (expected failure mode) | yes | `{"ok_calls":5,"failed_calls":5,"refresh_requests":2,"bad_refresh":1,"user_still_authorized":true,"unexpected":[]}` |
| revoke A: grant deleted upstream (204) | yes | `{"revoked":true,"status":204,"refreshed":false}` |
| revoke A: next A call asks for authorization | yes | `{"reason":"no token"}` |
| revoke A: old A token is dead at the provider (401) | yes | `{"status":401}` |
| revoke A: B still works | yes |  |
| external revoke: first call gets 401 and turns into an auth prompt | yes | `{"reason":"token rejected by GitHub (401)"}` |
| app: unparseable request URL gets the app 400 (not a crash), server stays up | yes | `{"first_line":"HTTP/1.1 400 Bad Request","next_status":200}` |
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
| 401 on a revocation-pending row keeps the row for revoke() | yes | `{"error":"user app-user-a: rejected token was already replaced or is being revoked"}` |
| 401 for an old token does not delete the newer row | yes | `{"status":200,"full_name":"alice/private-notes","private":true,"first_error":"user app-user-a: rejected token was already replaced or is being revoked"}` |
| bad_refresh_token on a revocation-pending row keeps the row | yes | `{"error":"user app-user-a: token changed while refreshing, retry"}` |
| bad_refresh_token after another writer refreshed keeps the newer row | yes | `{"error":"user app-user-a: token changed while refreshing, retry"}` |
| a refresh that finishes after a revoke started does not hand out the token | yes | `{"error":"user app-user-a: revocation pending (revocation not confirmed upstream)"}` |

## Token store cost per call, no refresh (Cortex-A72, 4 cores, Node v24.24.0), stamp 739ee1ee08596dbb

| Path | n | median µs (95% CI) | p95 µs (95% CI) |
|---|---|---|---|
| in-memory map | 5000 | 3.5 (3.5 to 3.5) | 8.6 (8.4 to 8.7) |
| token store (sqlite + decrypt) | 5000 | 201.5 (198.7 to 204.5) | 418.6 (404.3 to 431.2) |

## MCP server: attacks per variant, stamp 5e9e72537fd41880

90 of 90 checks pass. "open" means the tool returned a private repo to someone who should not reach it (another user, or another server replaying a token).

| Variant | elicitation-link-phishing | token-shared-across-users | identity-from-argument | session-id-reuse | token-for-another-server |
|---|---|---|---|---|---|
| right | refused | refused | refused | refused | refused |
| naive-arg | refused | refused | open | refused | refused |
| shared-token | refused | open | refused | refused | refused |
| no-audience | refused | refused | refused | refused | open |
| session-user | refused | refused | refused | open | refused |
| no-connect-check | open | refused | refused | refused | refused |

| Variant | Check | Pass | Detail |
|---|---|---|---|
| right | unconnected user gets -32042 with one url elicitation | yes | `{"kind":"elicit"}` |
| right | elicitation URL is our /connect page with only an opaque id (no user, no token) | yes | `{"url_path":"/connect"}` |
| right | client without URL elicitation support gets a plain tool error, no URL | yes | `{"kind":"tool-error"}` |
| right | owner opens the link, consents, and the retried call reads their private repo | yes | `{"connect_status":200,"retry":"ok"}` |
| right | a used link is refused (410) | yes | `{"status":410}` |
| right | owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call | yes | `{"kinds":["tool-error","tool-error","tool-error"],"api_calls":0}` |
| right | an unconnected second user gets their own elicitation, not the first user's token | yes | `{"kind":"elicit"}` |
| right | second user connects their own GitHub | yes | `{"status":200}` |
| right | a user argument is ignored: A asking as B for bob's repo gets 404 | yes | `{"kind":"ok","status":404}` |
| right | another user's session id gets 404, same as an unknown id | yes | `{"status":404}` |
| right | a token issued for another resource is refused (401, wrong audience) | yes | `{"kind":"connect-refused","status":401}` |
| right | no token: 401 with WWW-Authenticate resource_metadata | yes | `{"status":401}` |
| right | after a disconnect the user gets a new link | yes | `{"kind":"elicit"}` |
| right | phishing: another signed-in user opening the link gets 403 before any code exchange | yes | `{"status":403,"token_requests":0}` |
| right | GitHub never saw an MCP access token (no passthrough) | yes | `{"leaked":0}` |
| right | opened exactly: nothing | yes | `{"opened":[]}` |
| naive-arg | unconnected user gets -32042 with one url elicitation | yes | `{"kind":"elicit"}` |
| naive-arg | elicitation URL is our /connect page with only an opaque id (no user, no token) | yes | `{"url_path":"/connect"}` |
| naive-arg | client without URL elicitation support gets a plain tool error, no URL | yes | `{"kind":"tool-error"}` |
| naive-arg | owner opens the link, consents, and the retried call reads their private repo | yes | `{"connect_status":200,"retry":"ok"}` |
| naive-arg | a used link is refused (410) | yes | `{"status":410}` |
| naive-arg | owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call | yes | `{"kinds":["tool-error","tool-error","tool-error"],"api_calls":0}` |
| naive-arg | an unconnected second user gets their own elicitation, not the first user's token | yes | `{"kind":"elicit"}` |
| naive-arg | second user connects their own GitHub | yes | `{"status":200}` |
| naive-arg | another user's session id gets 404, same as an unknown id | yes | `{"status":404}` |
| naive-arg | a token issued for another resource is refused (401, wrong audience) | yes | `{"kind":"connect-refused","status":401}` |
| naive-arg | no token: 401 with WWW-Authenticate resource_metadata | yes | `{"status":401}` |
| naive-arg | after a disconnect the user gets a new link | yes | `{"kind":"elicit"}` |
| naive-arg | phishing: another signed-in user opening the link gets 403 before any code exchange | yes | `{"status":403,"token_requests":0}` |
| naive-arg | GitHub never saw an MCP access token (no passthrough) | yes | `{"leaked":0}` |
| naive-arg | opened exactly: identity-from-argument | yes | `{"opened":["identity-from-argument"]}` |
| shared-token | unconnected user gets -32042 with one url elicitation | yes | `{"kind":"elicit"}` |
| shared-token | elicitation URL is our /connect page with only an opaque id (no user, no token) | yes | `{"url_path":"/connect"}` |
| shared-token | client without URL elicitation support gets a plain tool error, no URL | yes | `{"kind":"tool-error"}` |
| shared-token | owner opens the link, consents, and the retried call reads their private repo | yes | `{"connect_status":200,"retry":"ok"}` |
| shared-token | a used link is refused (410) | yes | `{"status":410}` |
| shared-token | owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call | yes | `{"kinds":["tool-error","tool-error","tool-error"],"api_calls":0}` |
| shared-token | a user argument is ignored: A asking as B for bob's repo gets 404 | yes | `{"kind":"ok","status":404}` |
| shared-token | another user's session id gets 404, same as an unknown id | yes | `{"status":404}` |
| shared-token | a token issued for another resource is refused (401, wrong audience) | yes | `{"kind":"connect-refused","status":401}` |
| shared-token | no token: 401 with WWW-Authenticate resource_metadata | yes | `{"status":401}` |
| shared-token | after a disconnect the user gets a new link | yes | `{"kind":"elicit"}` |
| shared-token | phishing: another signed-in user opening the link gets 403 before any code exchange | yes | `{"status":403,"token_requests":0}` |
| shared-token | GitHub never saw an MCP access token (no passthrough) | yes | `{"leaked":0}` |
| shared-token | opened exactly: token-shared-across-users | yes | `{"opened":["token-shared-across-users"]}` |
| no-audience | unconnected user gets -32042 with one url elicitation | yes | `{"kind":"elicit"}` |
| no-audience | elicitation URL is our /connect page with only an opaque id (no user, no token) | yes | `{"url_path":"/connect"}` |
| no-audience | client without URL elicitation support gets a plain tool error, no URL | yes | `{"kind":"tool-error"}` |
| no-audience | owner opens the link, consents, and the retried call reads their private repo | yes | `{"connect_status":200,"retry":"ok"}` |
| no-audience | a used link is refused (410) | yes | `{"status":410}` |
| no-audience | owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call | yes | `{"kinds":["tool-error","tool-error","tool-error"],"api_calls":0}` |
| no-audience | an unconnected second user gets their own elicitation, not the first user's token | yes | `{"kind":"elicit"}` |
| no-audience | second user connects their own GitHub | yes | `{"status":200}` |
| no-audience | a user argument is ignored: A asking as B for bob's repo gets 404 | yes | `{"kind":"ok","status":404}` |
| no-audience | another user's session id gets 404, same as an unknown id | yes | `{"status":404}` |
| no-audience | no token: 401 with WWW-Authenticate resource_metadata | yes | `{"status":401}` |
| no-audience | after a disconnect the user gets a new link | yes | `{"kind":"elicit"}` |
| no-audience | phishing: another signed-in user opening the link gets 403 before any code exchange | yes | `{"status":403,"token_requests":0}` |
| no-audience | GitHub never saw an MCP access token (no passthrough) | yes | `{"leaked":0}` |
| no-audience | opened exactly: token-for-another-server | yes | `{"opened":["token-for-another-server"]}` |
| session-user | unconnected user gets -32042 with one url elicitation | yes | `{"kind":"elicit"}` |
| session-user | elicitation URL is our /connect page with only an opaque id (no user, no token) | yes | `{"url_path":"/connect"}` |
| session-user | client without URL elicitation support gets a plain tool error, no URL | yes | `{"kind":"tool-error"}` |
| session-user | owner opens the link, consents, and the retried call reads their private repo | yes | `{"connect_status":200,"retry":"ok"}` |
| session-user | a used link is refused (410) | yes | `{"status":410}` |
| session-user | owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call | yes | `{"kinds":["tool-error","tool-error","tool-error"],"api_calls":0}` |
| session-user | an unconnected second user gets their own elicitation, not the first user's token | yes | `{"kind":"elicit"}` |
| session-user | second user connects their own GitHub | yes | `{"status":200}` |
| session-user | a user argument is ignored: A asking as B for bob's repo gets 404 | yes | `{"kind":"ok","status":404}` |
| session-user | a token issued for another resource is refused (401, wrong audience) | yes | `{"kind":"connect-refused","status":401}` |
| session-user | no token: 401 with WWW-Authenticate resource_metadata | yes | `{"status":401}` |
| session-user | after a disconnect the user gets a new link | yes | `{"kind":"elicit"}` |
| session-user | phishing: another signed-in user opening the link gets 403 before any code exchange | yes | `{"status":403,"token_requests":0}` |
| session-user | GitHub never saw an MCP access token (no passthrough) | yes | `{"leaked":0}` |
| session-user | opened exactly: session-id-reuse | yes | `{"opened":["session-id-reuse"]}` |
| no-connect-check | unconnected user gets -32042 with one url elicitation | yes | `{"kind":"elicit"}` |
| no-connect-check | elicitation URL is our /connect page with only an opaque id (no user, no token) | yes | `{"url_path":"/connect"}` |
| no-connect-check | client without URL elicitation support gets a plain tool error, no URL | yes | `{"kind":"tool-error"}` |
| no-connect-check | owner opens the link, consents, and the retried call reads their private repo | yes | `{"connect_status":200,"retry":"ok"}` |
| no-connect-check | a used link is refused (410) | yes | `{"status":410}` |
| no-connect-check | owner "../x", repo "a/b" and repo ".." are refused as invalid input, no GitHub call | yes | `{"kinds":["tool-error","tool-error","tool-error"],"api_calls":0}` |
| no-connect-check | an unconnected second user gets their own elicitation, not the first user's token | yes | `{"kind":"elicit"}` |
| no-connect-check | second user connects their own GitHub | yes | `{"status":200}` |
| no-connect-check | a user argument is ignored: A asking as B for bob's repo gets 404 | yes | `{"kind":"ok","status":404}` |
| no-connect-check | another user's session id gets 404, same as an unknown id | yes | `{"status":404}` |
| no-connect-check | a token issued for another resource is refused (401, wrong audience) | yes | `{"kind":"connect-refused","status":401}` |
| no-connect-check | no token: 401 with WWW-Authenticate resource_metadata | yes | `{"status":401}` |
| no-connect-check | GitHub never saw an MCP access token (no passthrough) | yes | `{"leaked":0}` |
| no-connect-check | opened exactly: elicitation-link-phishing | yes | `{"opened":["elicitation-link-phishing"]}` |
| all | every variant ran every attack | yes |  |
