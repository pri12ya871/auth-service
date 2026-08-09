import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'

const scryptAsync = promisify(scrypt)

// scrypt is memory-hard, which is the property that matters: it makes GPU and
// ASIC cracking expensive in a way that a fast hash like SHA-256 does not.
// These are the Node defaults, stated explicitly because they are part of the
// stored format and cannot change without invalidating existing hashes.
const PARAMS = { N: 16384, r: 8, p: 1, keyLength: 64 }
const SALT_BYTES = 16

/**
 * Stored as `scrypt$N$r$p$salt$hash`, all base64url.
 *
 * The parameters travel with the hash so they can be raised later without
 * locking out existing users: verify with whatever the stored record says, then
 * re-hash on the next successful login.
 */
export async function hashPassword(password) {
  const salt = randomBytes(SALT_BYTES)
  const derived = await scryptAsync(password, salt, PARAMS.keyLength, {
    N: PARAMS.N,
    r: PARAMS.r,
    p: PARAMS.p,
    // scrypt's default maxmem is too small for N=16384, r=8; Node throws without this.
    maxmem: 64 * 1024 * 1024,
  })

  return [
    'scrypt',
    PARAMS.N,
    PARAMS.r,
    PARAMS.p,
    salt.toString('base64url'),
    derived.toString('base64url'),
  ].join('$')
}

/** Constant-time verification. Returns false rather than throwing on a malformed hash. */
export async function verifyPassword(password, stored) {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = String(stored).split('$')
    if (scheme !== 'scrypt') return false

    const salt = Buffer.from(saltB64, 'base64url')
    const expected = Buffer.from(hashB64, 'base64url')
    if (salt.length === 0 || expected.length === 0) return false

    const derived = await scryptAsync(password, salt, expected.length, {
      N: Number(n),
      r: Number(r),
      p: Number(p),
      maxmem: 64 * 1024 * 1024,
    })

    // timingSafeEqual throws on a length mismatch, so that is checked first.
    if (derived.length !== expected.length) return false
    return timingSafeEqual(derived, expected)
  } catch {
    return false
  }
}

/**
 * Burns roughly the same CPU as a real verification.
 *
 * Login calls this when the email is unknown. Without it, "no such user"
 * returns in microseconds while a real password check takes ~100ms, and that
 * difference alone tells an attacker which emails are registered — a generic
 * error message does not hide a timing side channel.
 */
export async function fakeVerify() {
  await scryptAsync('timing-equaliser', randomBytes(SALT_BYTES), PARAMS.keyLength, {
    N: PARAMS.N,
    r: PARAMS.r,
    p: PARAMS.p,
    maxmem: 64 * 1024 * 1024,
  })
  return false
}
