# Per-user OAuth for agent tool calls: Arcade vs a token store

```bash
npm ci
npm run test:offline        # token store + consent app vs a mock GitHub: 41 checks, no network
npm run bench:store         # what the store adds per call (SQLite read + AES-GCM decrypt)
npm run summarize           # writes results/summary.md
```

An agent calls GitHub tools for two different users. This repo builds the
per-user auth twice and measures both:

- **Token store** (`tokenstore/`): GitHub App user tokens via authorization
  code + PKCE, with the state bound to the starting browser (login CSRF),
  AES-256-GCM encrypted in SQLite with the user id as AAD, refresh with
  rotating single-use refresh tokens, and fail-closed revocation (the row is
  deleted only after GitHub confirms with 204; until then tool calls are
  blocked).
- **Consent app** (`app/authorize-app.mjs`): the user always comes from a
  server-side session, never from the request; each Arcade flow is bound to
  the session that started it.
- **Arcade** (`scripts/10-authorize-server.mjs`, `scripts/20-bench.mjs`): the
  Arcade SDK (`@arcadeai/arcadejs`) on the free plan, `auth.start` per user, a
  custom user verifier route, and `tools.execute` with Arcade's GitHub tools.

## Scripts

| Script | Needs | What it does |
|---|---|---|
| `test-offline.mjs` | nothing | Two users, AAD row swap, state replay, PKCE, expiry refresh, refresh race with and without single-flight, two replicas, revoke one user, external revoke, login CSRF, session and Arcade verifier binding, revoke with an expired token, revoke during a grant endpoint outage, conditional deletes on 401 and bad_refresh_token, malformed request URL |
| `bench-store-overhead.mjs` | nothing | 5,000 token lookups from a 1,000-user store vs an in-memory map |
| `00-create-github-apps.mjs` | org owner in a browser | Creates the two throwaway GitHub Apps with the manifest flow; writes credentials to the env file |
| `10-authorize-server.mjs` | test accounts in a browser | Runs the consent app: `/login?as=a`, then `/ts/start` and `/arcade/start`, one browser profile per test user |
| `20-bench.mjs` | both paths authorized | Identity check, then 100 interleaved rounds of "get repository" per user and path (210 Arcade calls) |
| `30-revoke.mjs` | after the bench | Revokes user A on both paths; checks A, B and A's old token upstream |
| `31-expiry.mjs` | 8 h after consent | First call after the 8-hour GitHub token expiry, per path |
| `32-refresh-race.mjs` | user A authorized | Sends one refresh token 5 times at once to real GitHub |
| `summarize.mjs` | any results | Medians, p95, bootstrap CIs, paired overhead vs the direct call |

`/login` in the consent app is a local demo login with no password: the
server binds to 127.0.0.1 only and refuses a non-loopback `REDIRECT_BASE`.

Secrets live in an env file outside the repo (`.env.example` lists them),
never in argv. Every results file is stamped with a hash of the code that
wrote it; the summarizer refuses mixed stamps.

## Results

See `results/summary.md`.
