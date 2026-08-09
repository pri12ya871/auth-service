# auth-service

A JWT authentication service with **refresh-token rotation and reuse detection**,
role-based access control, and rate-limited login — built on Node's own crypto,
SQLite and test runner.

**One runtime dependency: Express.** The database (`node:sqlite`), password hashing
(`node:crypto` scrypt), JWT signing, and the test runner (`node:test`) all ship with
Node. There is no database server to install and nothing to compile, so the whole
thing is `npm install && npm start`.

![Node](https://img.shields.io/badge/Node-22%2B-339933) ![Express](https://img.shields.io/badge/Express-4-000000) ![Tests](https://img.shields.io/badge/tests-43%20passing-34d399) ![License](https://img.shields.io/badge/license-MIT-green)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/pri12ya871/auth-service)

> **Note on the hosted demo:** Render's free plan has no persistent disk, so the SQLite
> file lives in the container and is wiped on every restart and spin-down. Accounts
> created against a free-tier deploy do not survive. That is fine for trying the API and
> wrong for anything else — a real deployment wants a paid disk or Postgres.

## Quick start

```bash
npm install
cp .env.example .env
npm start
```

Serves on `http://localhost:4000`.

| Command | What it does |
| --- | --- |
| `npm start` | Apply schema, then serve |
| `npm run dev` | Same, with `--watch` |
| `npm test` | 43 tests, no framework |
| `npm run migrate` | Apply the schema on its own |
| `npm run promote -- <email>` | Make a user an admin |

## API

| Method | Route | Auth | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | — | Create an account, returns a session |
| `POST` | `/api/auth/login` | — | Exchange credentials for tokens |
| `POST` | `/api/auth/refresh` | refresh token | Rotate tokens |
| `POST` | `/api/auth/logout` | refresh token | End one session |
| `POST` | `/api/auth/logout-all` | bearer | End every session for the user |
| `GET` | `/api/users/me` | bearer | Current user + active session count |
| `GET` | `/api/users` | bearer, **admin** | Paginated user list |
| `GET` | `/health` | — | Liveness + database check |

Errors are uniform: `{"error": {"code", "message", "details?"}}`.

## The interesting part: refresh-token rotation

An access token is a signed claim that anyone can verify offline. That makes it fast
and makes it **impossible to revoke** — once issued, it is valid until it expires. So
access tokens here live 15 minutes and carry no authority to renew themselves.

Renewal is the refresh token's job, and refresh tokens are the opposite kind of thing:
opaque random strings checked against a database row that can be deleted.

Every refresh **rotates**: the presented token is marked used and a replacement is
issued in the same *family* (one family per login). This is what makes theft
detectable.

```
login ─> A
         A ──refresh──> B          A is now rotated
                        B ──refresh──> C

attacker replays A  ─>  A is already rotated
                        ─> only a copy could still hold A
                        ─> revoke the entire family
```

A legitimate client only ever holds the newest token — it discards each one as it
rotates. So a rotated token arriving on the wire is *evidence of a copy*. The service
cannot tell which of the two callers is the thief, so it revokes the whole family and
forces a fresh login. The real user gets logged out, which is the correct trade: a
brief interruption beats an attacker with a renewing session.

Verified end to end, not just in unit tests:

```
=== Attacker replays stolen token A ===
HTTP 401  {"code":"UNAUTHORIZED","message":"Refresh token reuse detected; all sessions revoked"}

=== Legit client's token B, after the breach was detected ===
HTTP 401  {"code":"UNAUTHORIZED","message":"Refresh token revoked"}
```

```
┌─────────┬──────────────┬────────────┬─────────┬──────────────────┐
│ (index) │ hash         │ family     │ rotated │ revoked_reason   │
├─────────┼──────────────┼────────────┼─────────┼──────────────────┤
│ 0       │ '0MjYLiy-4w' │ '8c5b03e5' │ 1       │ 'reuse_detected' │
│ 1       │ 'yWrk0v5B_R' │ '8c5b03e5' │ 0       │ 'reuse_detected' │
└─────────┴──────────────┴────────────┴─────────┴──────────────────┘
```

Note the `hash` column — refresh tokens are stored as SHA-256 digests, never raw, so a
database dump yields no usable sessions.

## Other decisions worth defending

**Passwords use scrypt, refresh tokens use SHA-256.** These look inconsistent and
aren't. scrypt is deliberately slow and memory-hard because passwords are low-entropy
and guessable — the cost is the defence. A refresh token is 256 bits from a CSPRNG:
there is nothing to guess, so a slow KDF would only tax every refresh for no security.
Match the primitive to the threat, not to habit.

**An unknown email costs the same as a wrong password.** Login runs a throwaway scrypt
when the email doesn't exist. Without it, "no such user" returns in microseconds while
a real check takes ~100ms — and that gap enumerates your users regardless of how
carefully worded the error message is. There is a test asserting the two paths stay
within the same order of magnitude.

**JWT verification is hand-written, and rejects `alg` before it verifies.** The two
classic breaks are covered by tests: a token claiming `{"alg":"none"}`, and an RS256
header over an HMAC signature. Both are refused because the algorithm is compared
against the single supported one *before* any signature work happens. The signature
comparison is `timingSafeEqual`, so it can't be brute-forced a byte at a time.

*Honest caveat:* rolling your own JWT is a teaching decision, not a production
recommendation. This implementation supports exactly one algorithm and none of the
JWK/JWE surface. At work I would use a maintained library — but knowing what the
library does is the point of writing it out.

**Admin is granted from the CLI, not over HTTP.** `npm run promote -- email@x.com`.
Any endpoint that grants admin is an endpoint an attacker can attack; making the first
admin a deployment action means escalation requires shell access. Promotion also
revokes the user's sessions, because a role change can't reach into an already-issued
access token:

```
=== Old token still says role=user, so it is still refused ===
HTTP 403
```

That staleness is inherent to stateless tokens. The mitigations are short lifetimes,
revoking refresh tokens on privilege changes, and reading through to the database on
endpoints where freshness matters — `/api/users/me` does exactly that.

**Registration races are settled by the unique index**, not by `SELECT`-then-`INSERT`.
Two simultaneous signups for one address both pass a check-then-insert; only the
constraint stops the second.

**The rate limiter is honest about being in-memory.** Per-process state means N
instances allow N× the requests, and a fixed window lets a burst straddle the
boundary. Redis fixes both. It is here to blunt online password guessing, which it
does, and it's keyed on IP **and** email so one attacker can't lock every account from
a shared address.

## Testing

43 tests via `node --test` — no Jest, no supertest. Integration tests boot the real app
against an in-memory SQLite database on an ephemeral port and talk to it with `fetch`,
so routing, JSON parsing, status codes and the error handler are all exercised.

What's covered beyond the happy path:

- **Token forgery** — tampered payloads, wrong secret, `alg: none`, RS256/HS256 confusion, non-JSON payloads
- **Reuse detection** — replay after rotation kills the family; a 5-deep refresh chain still works
- **Enumeration** — wrong password and unknown email return byte-identical responses
- **Privilege escalation** — a self-signed `role: admin` token is rejected
- **Session isolation** — logging out one device leaves the others alive
- **Rate limiting** — 429 with `Retry-After`, and one target can't lock out another
- **Input handling** — malformed JSON is a 400 not a 500; oversized passwords are refused before reaching the KDF

```bash
npm test
```

## Layout

```
src/
  lib/         jwt.js, password.js, refreshTokens.js, validate.js, errors.js
  services/    authService.js   — register, login, rotation, revocation
  middleware/  authenticate.js, rateLimit.js, errorHandler.js
  routes/      auth.js, users.js
  db/          schema.sql, index.js, migrate.js, promote.js
test/          jwt, password, and full HTTP integration suites
```

## Known limits

Things a production deployment would need that this doesn't have — listed because
pretending otherwise would be worse:

- **No email verification or password reset.** Both need a mail provider.
- **Tokens are returned in the JSON body**, not set as `httpOnly` cookies. Fine for a
  native or mobile client; a browser SPA should prefer cookies plus CSRF protection.
- **SQLite** suits one process. Multiple instances need Postgres — the SQL is
  standard enough that the port is mostly the driver.
- **In-memory rate limiting** doesn't survive a restart or coordinate across instances.

## License

MIT
