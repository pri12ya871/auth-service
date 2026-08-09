import { createHmac, timingSafeEqual } from 'node:crypto'

/**
 * A minimal HS256 JWT implementation.
 *
 * Written out rather than pulled from a library on purpose: the point of this
 * project is to show the mechanism, and a JWT is genuinely just
 * `base64url(header).base64url(payload).hmac(...)`. In production code at work
 * I would use a maintained library — this one supports exactly one algorithm
 * and none of the JWK/JWE surface that makes the real ones large.
 *
 * The two failure modes that make hand-rolled JWT verification dangerous are
 * both handled below:
 *
 *  - The `alg` header is never trusted. It is compared against the one algorithm
 *    this module supports, so a token claiming `{"alg":"none"}` — or an RS256
 *    token replayed against an HMAC verifier with the public key as the secret —
 *    is rejected before any signature work happens.
 *  - The signature comparison is constant-time, so it cannot be brute-forced a
 *    byte at a time by measuring how long the rejection takes.
 */

const ALGORITHM = 'HS256'

const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url')

function sign(input, secret) {
  return createHmac('sha256', secret).update(input).digest('base64url')
}

export function signToken(payload, secret, { expiresIn, issuer } = {}) {
  const now = Math.floor(Date.now() / 1000)

  const body = {
    ...payload,
    iat: now,
    ...(issuer ? { iss: issuer } : {}),
    ...(expiresIn ? { exp: now + expiresIn } : {}),
  }

  const input = `${encode({ alg: ALGORITHM, typ: 'JWT' })}.${encode(body)}`
  return `${input}.${sign(input, secret)}`
}

export class TokenError extends Error {
  constructor(reason) {
    super(reason)
    this.name = 'TokenError'
  }
}

export function verifyToken(token, secret, { issuer } = {}) {
  if (typeof token !== 'string') throw new TokenError('Malformed token')

  const parts = token.split('.')
  if (parts.length !== 3) throw new TokenError('Malformed token')

  const [headerB64, payloadB64, signatureB64] = parts

  let header
  let payload
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'))
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'))
  } catch {
    throw new TokenError('Malformed token')
  }

  // Checked before verifying, so an attacker-supplied algorithm is never used.
  if (header?.alg !== ALGORITHM) throw new TokenError('Unsupported algorithm')

  const expected = sign(`${headerB64}.${payloadB64}`, secret)
  const a = Buffer.from(signatureB64)
  const b = Buffer.from(expected)
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new TokenError('Invalid signature')
  }

  const now = Math.floor(Date.now() / 1000)
  if (typeof payload.exp === 'number' && now >= payload.exp) {
    throw new TokenError('Token expired')
  }
  if (issuer && payload.iss !== issuer) {
    throw new TokenError('Unexpected issuer')
  }

  return payload
}
