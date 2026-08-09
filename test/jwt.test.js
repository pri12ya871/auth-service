import test from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'

import { signToken, verifyToken, TokenError } from '../src/lib/jwt.js'

const SECRET = 'a-secret-that-is-long-enough-for-testing'

const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url')

test('a signed token round-trips its claims', () => {
  const token = signToken({ sub: 'user-1', role: 'admin' }, SECRET, { expiresIn: 60 })
  const claims = verifyToken(token, SECRET)

  assert.equal(claims.sub, 'user-1')
  assert.equal(claims.role, 'admin')
  assert.ok(claims.iat <= Math.floor(Date.now() / 1000))
  assert.ok(claims.exp > claims.iat)
})

test('the issuer is recorded and checked', () => {
  const token = signToken({ sub: 'u' }, SECRET, { expiresIn: 60, issuer: 'auth-service' })

  assert.equal(verifyToken(token, SECRET, { issuer: 'auth-service' }).iss, 'auth-service')
  assert.throws(() => verifyToken(token, SECRET, { issuer: 'other' }), TokenError)
})

test('a token signed with a different secret is rejected', () => {
  const token = signToken({ sub: 'u' }, 'attacker-secret', { expiresIn: 60 })
  assert.throws(() => verifyToken(token, SECRET), TokenError)
})

test('tampering with the payload invalidates the signature', () => {
  const token = signToken({ sub: 'u', role: 'user' }, SECRET, { expiresIn: 60 })
  const [header, , signature] = token.split('.')

  // The classic privilege escalation attempt: swap the payload, keep the signature.
  const forged = `${header}.${encode({ sub: 'u', role: 'admin' })}.${signature}`

  assert.throws(() => verifyToken(forged, SECRET), TokenError)
})

test('the "none" algorithm is refused even when the signature is empty', () => {
  const header = encode({ alg: 'none', typ: 'JWT' })
  const payload = encode({ sub: 'u', role: 'admin' })

  assert.throws(() => verifyToken(`${header}.${payload}.`, SECRET), TokenError)
})

test('an algorithm swap cannot smuggle a token past the verifier', () => {
  // A token whose header claims RS256 but is actually HMAC-signed with the same
  // secret. Rejecting on `alg` before verifying is what stops this.
  const header = encode({ alg: 'RS256', typ: 'JWT' })
  const payload = encode({ sub: 'u', role: 'admin' })
  const signature = createHmac('sha256', SECRET).update(`${header}.${payload}`).digest('base64url')

  assert.throws(() => verifyToken(`${header}.${payload}.${signature}`, SECRET), TokenError)
})

test('an expired token is rejected', () => {
  const token = signToken({ sub: 'u' }, SECRET, { expiresIn: -1 })
  assert.throws(() => verifyToken(token, SECRET), { message: 'Token expired' })
})

test('malformed input is rejected rather than throwing something unexpected', () => {
  for (const bad of ['', 'not-a-token', 'a.b', 'a.b.c.d', null, undefined, 42, {}]) {
    assert.throws(() => verifyToken(bad, SECRET), TokenError, `should reject ${String(bad)}`)
  }
})

test('a token with a non-JSON payload is rejected', () => {
  const header = encode({ alg: 'HS256', typ: 'JWT' })
  const payload = Buffer.from('not json').toString('base64url')
  const signature = createHmac('sha256', SECRET).update(`${header}.${payload}`).digest('base64url')

  assert.throws(() => verifyToken(`${header}.${payload}.${signature}`, SECRET), TokenError)
})
