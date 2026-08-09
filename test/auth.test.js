import test, { before, after, beforeEach } from 'node:test'
import assert from 'node:assert/strict'

import { startTestServer, uniqueEmail, PASSWORD } from './helpers.js'

let server

before(async () => {
  server = await startTestServer()
})

after(async () => {
  await server.close()
})

beforeEach(() => {
  server.resetLimits()
})

const register = (email = uniqueEmail(), password = PASSWORD) =>
  server.post('/api/auth/register', { body: { email, password } })

// ---------- registration ----------

test('registering returns a session and never echoes the password', async () => {
  const email = uniqueEmail()
  const res = await register(email)

  assert.equal(res.status, 201)
  assert.equal(res.body.user.email, email)
  assert.equal(res.body.user.role, 'user')
  assert.ok(res.body.accessToken)
  assert.ok(res.body.refreshToken)
  assert.equal(res.body.tokenType, 'Bearer')

  const serialised = JSON.stringify(res.body)
  assert.ok(!serialised.includes(PASSWORD))
  assert.ok(!serialised.includes('password_hash'))
  assert.equal(res.body.user.password_hash, undefined)
})

test('emails are matched case-insensitively', async () => {
  const email = uniqueEmail()
  assert.equal((await register(email)).status, 201)

  const duplicate = await register(email.toUpperCase())
  assert.equal(duplicate.status, 409)

  // And the original address still logs in through the uppercase form.
  const login = await server.post('/api/auth/login', {
    body: { email: email.toUpperCase(), password: PASSWORD },
  })
  assert.equal(login.status, 200)
})

test('weak or malformed registrations are rejected with field details', async () => {
  const short = await server.post('/api/auth/register', {
    body: { email: uniqueEmail(), password: 'short' },
  })
  assert.equal(short.status, 422)
  assert.ok(short.body.error.details.password)

  const badEmail = await server.post('/api/auth/register', {
    body: { email: 'not-an-email', password: PASSWORD },
  })
  assert.equal(badEmail.status, 422)
  assert.ok(badEmail.body.error.details.email)
})

test('an over-long password is refused rather than fed to the KDF', async () => {
  const res = await server.post('/api/auth/register', {
    body: { email: uniqueEmail(), password: 'x'.repeat(5000) },
  })
  assert.equal(res.status, 422)
})

// ---------- login ----------

test('login succeeds with the right password', async () => {
  const email = uniqueEmail()
  await register(email)

  const res = await server.post('/api/auth/login', { body: { email, password: PASSWORD } })
  assert.equal(res.status, 200)
  assert.ok(res.body.accessToken)
})

test('a wrong password and an unknown email give the identical response', async () => {
  const email = uniqueEmail()
  await register(email)

  const wrongPassword = await server.post('/api/auth/login', {
    body: { email, password: 'definitely-not-the-password' },
  })
  const unknownUser = await server.post('/api/auth/login', {
    body: { email: uniqueEmail(), password: PASSWORD },
  })

  // Any difference here — status, code or wording — is a user-enumeration oracle.
  assert.equal(wrongPassword.status, 401)
  assert.equal(unknownUser.status, 401)
  assert.deepEqual(wrongPassword.body, unknownUser.body)
})

test('each login starts an independent session', async () => {
  const email = uniqueEmail()
  await register(email)

  const first = await server.post('/api/auth/login', { body: { email, password: PASSWORD } })
  const second = await server.post('/api/auth/login', { body: { email, password: PASSWORD } })

  assert.notEqual(first.body.refreshToken, second.body.refreshToken)

  // Logging out of one leaves the other usable — separate token families.
  await server.post('/api/auth/logout', { body: { refreshToken: first.body.refreshToken } })

  const stillValid = await server.post('/api/auth/refresh', {
    body: { refreshToken: second.body.refreshToken },
  })
  assert.equal(stillValid.status, 200)
})

// ---------- refresh rotation ----------

test('refreshing rotates the token and returns a new pair', async () => {
  const { body: session } = await register()

  const res = await server.post('/api/auth/refresh', {
    body: { refreshToken: session.refreshToken },
  })

  assert.equal(res.status, 200)
  assert.notEqual(res.body.refreshToken, session.refreshToken)
  assert.ok(res.body.accessToken)
})

test('a rotated refresh token cannot be used again', async () => {
  const { body: session } = await register()

  const first = await server.post('/api/auth/refresh', {
    body: { refreshToken: session.refreshToken },
  })
  assert.equal(first.status, 200)

  const replay = await server.post('/api/auth/refresh', {
    body: { refreshToken: session.refreshToken },
  })
  assert.equal(replay.status, 401)
})

test('reusing a rotated token revokes the whole family', async () => {
  const { body: session } = await register()

  // The legitimate client rotates once and holds token B.
  const rotated = await server.post('/api/auth/refresh', {
    body: { refreshToken: session.refreshToken },
  })
  const liveToken = rotated.body.refreshToken

  // An attacker replays the stolen token A. Only a copy could still hold it.
  const replay = await server.post('/api/auth/refresh', {
    body: { refreshToken: session.refreshToken },
  })
  assert.equal(replay.status, 401)
  assert.match(replay.body.error.message, /reuse/i)

  // The real client's token B is now dead too. That is the intended outcome:
  // the service cannot tell attacker from victim, so it ends the session and
  // forces a fresh login.
  const afterBreach = await server.post('/api/auth/refresh', {
    body: { refreshToken: liveToken },
  })
  assert.equal(afterBreach.status, 401)
})

test('a chain of refreshes keeps working', async () => {
  const { body: session } = await register()
  let token = session.refreshToken

  for (let i = 0; i < 5; i++) {
    const res = await server.post('/api/auth/refresh', { body: { refreshToken: token } })
    assert.equal(res.status, 200, `refresh ${i + 1} should succeed`)
    token = res.body.refreshToken
  }
})

test('an unknown or missing refresh token is refused', async () => {
  assert.equal(
    (await server.post('/api/auth/refresh', { body: { refreshToken: 'nonsense' } })).status,
    401,
  )
  assert.equal((await server.post('/api/auth/refresh', { body: {} })).status, 400)
})

// ---------- logout ----------

test('logout kills the session', async () => {
  const { body: session } = await register()

  const res = await server.post('/api/auth/logout', {
    body: { refreshToken: session.refreshToken },
  })
  assert.equal(res.status, 204)

  const after = await server.post('/api/auth/refresh', {
    body: { refreshToken: session.refreshToken },
  })
  assert.equal(after.status, 401)
})

test('logging out an unknown token still returns 204', async () => {
  const res = await server.post('/api/auth/logout', { body: { refreshToken: 'never-existed' } })
  assert.equal(res.status, 204)
})

test('logout-all ends every session for the user', async () => {
  const email = uniqueEmail()
  const { body: first } = await register(email)
  const { body: second } = await server.post('/api/auth/login', {
    body: { email, password: PASSWORD },
  })

  const res = await server.post('/api/auth/logout-all', { token: first.accessToken })
  assert.equal(res.status, 200)
  assert.ok(res.body.revoked >= 2)

  for (const token of [first.refreshToken, second.refreshToken]) {
    assert.equal((await server.post('/api/auth/refresh', { body: { refreshToken: token } })).status, 401)
  }
})

// ---------- protected routes ----------

test('/api/users/me requires a valid bearer token', async () => {
  const { body: session } = await register()

  const ok = await server.get('/api/users/me', { token: session.accessToken })
  assert.equal(ok.status, 200)
  assert.equal(ok.body.user.id, session.user.id)
  assert.equal(ok.body.activeSessions, 1)

  assert.equal((await server.get('/api/users/me')).status, 401)
  assert.equal((await server.get('/api/users/me', { token: 'garbage' })).status, 401)
})

test('a token signed by someone else is refused', async () => {
  const { signToken } = await import('../src/lib/jwt.js')
  const forged = signToken({ sub: 'anyone', role: 'admin' }, 'attacker-secret', {
    expiresIn: 900,
    issuer: 'auth-service',
  })

  assert.equal((await server.get('/api/users/me', { token: forged })).status, 401)
})

test('listing users is admin-only', async () => {
  const { body: session } = await register()

  const denied = await server.get('/api/users', { token: session.accessToken })
  assert.equal(denied.status, 403)
  assert.equal(denied.body.error.code, 'FORBIDDEN')
})

test('a self-signed admin claim does not grant admin access', async () => {
  const { signToken } = await import('../src/lib/jwt.js')

  // Right shape, right issuer, wrong secret — the signature is what matters.
  const forged = signToken({ sub: 'x', email: 'x@example.com', role: 'admin' }, 'not-the-secret', {
    expiresIn: 900,
    issuer: 'auth-service',
  })

  assert.equal((await server.get('/api/users', { token: forged })).status, 401)
})

// ---------- rate limiting ----------

test('repeated failed logins are rate limited', async () => {
  const email = uniqueEmail()
  await register(email)
  server.resetLimits()

  let limited = null
  for (let i = 0; i < 15; i++) {
    const res = await server.post('/api/auth/login', { body: { email, password: 'wrong-password' } })
    if (res.status === 429) {
      limited = res
      break
    }
  }

  assert.ok(limited, 'expected a 429 within 15 attempts')
  assert.equal(limited.body.error.code, 'RATE_LIMITED')
  assert.ok(limited.headers.get('retry-after'))
})

test('the limiter is scoped per email, so one target cannot lock out another', async () => {
  const victim = uniqueEmail()
  const other = uniqueEmail()
  await register(victim)
  await register(other)
  server.resetLimits()

  for (let i = 0; i < 15; i++) {
    await server.post('/api/auth/login', { body: { email: victim, password: 'wrong-password' } })
  }

  const unaffected = await server.post('/api/auth/login', { body: { email: other, password: PASSWORD } })
  assert.equal(unaffected.status, 200)
})

// ---------- plumbing ----------

test('health reports the database status', async () => {
  const res = await server.get('/health')
  assert.equal(res.status, 200)
  assert.equal(res.body.database, 'up')
})

test('an unknown route returns a structured 404', async () => {
  const missing = await server.get('/api/nope')

  assert.equal(missing.status, 404)
  assert.equal(missing.body.error.code, 'NOT_FOUND')
})

test('malformed JSON is a 400, not a 500', async () => {
  const response = await fetch(`${server.base}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{"email": "broken",',
  })
  const body = await response.json()

  // express.json() throws a SyntaxError here; without explicit handling the
  // error middleware would report a client mistake as a server fault.
  assert.equal(response.status, 400)
  assert.equal(body.error.code, 'BAD_REQUEST')
})

test('the server does not advertise its framework', async () => {
  const response = await fetch(`${server.base}/health`)
  assert.equal(response.headers.get('x-powered-by'), null)
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
})
