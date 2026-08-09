import { createHash, randomBytes } from 'node:crypto'

const TOKEN_BYTES = 32

/**
 * Refresh tokens are opaque random strings, not JWTs.
 *
 * That is the whole point: a JWT is valid until it expires because verification
 * is offline, whereas an opaque token is checked against a row that can be
 * deleted. Refresh tokens must be revocable, so they get a database lookup.
 */
export function generateRefreshToken() {
  return randomBytes(TOKEN_BYTES).toString('base64url')
}

/**
 * Stored hashed, so a leaked database yields no usable sessions.
 *
 * A plain SHA-256 is right here, where scrypt would be wrong: the input is 256
 * bits of entropy from a CSPRNG, not a guessable human password, so there is
 * nothing for an attacker to brute-force and no reason to pay a slow KDF on
 * every refresh.
 */
export function hashRefreshToken(token) {
  return createHash('sha256').update(token).digest('base64url')
}
