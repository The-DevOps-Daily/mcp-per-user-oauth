# Per-user OAuth for MCP tool calls

```bash
npm ci
npm run test:mcp        # MCP server + consent app + token store vs a mock GitHub: 6 variants, 5 attacks each
npm run test:offline    # the token store and consent app on their own: refresh, revoke, login CSRF
npm run bench:store     # what the store adds per tool call (SQLite read + AES-GCM decrypt)
npm run summarize       # writes results/summary.md
```

Node 24 or newer. Everything runs on loopback against `mock/github-mock.mjs`;
no network, no accounts, no secrets.

An MCP server exposes one tool, `github_get_repo`, that must run with the
calling user's own GitHub access. When the user has not connected GitHub, the
tool call fails with a URL mode elicitation (error `-32042`, MCP 2025-11-25)
pointing at the server's own `/connect` page. That page checks that the
signed-in user is the user the link was made for, then starts a GitHub
authorization code + PKCE flow. Tokens are stored per user, encrypted.

`scripts/test-mcp.mjs` builds that server six times: once without known
mistakes (`right`) and once per mistake. Each broken variant must open exactly
the attack its mistake allows and nothing else; the right one must refuse all
five and pass the positive checks. "Open" means the tool returned a private
repository to someone who should not reach it: another user's agent, or (for
`no-audience`) another server replaying a user's token. The mock returns only
a repository's name and visibility.

| Variant | The mistake |
|---|---|
| `right` | none known |
| `naive-arg` | the tool takes the user from a tool argument |
| `shared-token` | GitHub tokens keyed by the MCP client app instead of the user |
| `no-audience` | accepts MCP tokens issued for another resource |
| `session-user` | trusts whoever opened the MCP session, not the token on each request |
| `no-connect-check` | `/connect` and the OAuth callback skip the same-user check (link phishing, COAT) |

## Files

| Path | What it is |
|---|---|
| `mcp/server.mjs` | Streamable HTTP MCP server, bearer check with audience, session-to-user binding, the tool and the elicitation |
| `mcp/tokens.mjs` | stand-in for the MCP authorization server: short-lived HMAC tokens with `sub`, `aud`, `client_id` |
| `app/authorize-app.mjs` | consent web app: `/connect`, the GitHub callback, and an Arcade-style custom user verifier route |
| `tokenstore/` | GitHub App user tokens: PKCE, state bound to the browser and user, AES-256-GCM with the user id as AAD, single-flight refresh, fail-closed revoke |
| `mock/github-mock.mjs` | mock GitHub: authorize, token, refresh with single-use refresh tokens, grant revocation, `/user`, `/repos` |

The Arcade route in the consent app (`/arcade/start`, `/arcade/verify`) is
checked against a stub of the Arcade SDK calls (`auth.start`,
`auth.confirmUser`, `auth.waitForCompletion`), not against a live Arcade
account.

`/login` in the consent app is a demo login with no password, for the tests.
Every server here binds to 127.0.0.1. Do not deploy any of it as is.

Every results file is stamped with a hash of the code that wrote it; the
summarizer refuses mixed stamps.

## Results

See [`results/summary.md`](results/summary.md).

MIT licensed.
