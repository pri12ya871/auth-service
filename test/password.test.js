import test from 'node:test'
import assert from 'node:assert/strict'

import { hashPassword, verifyPassword, fakeVerify } from '../src/lib/password.js'

test('a password verifies against its own hash', async () => {
  const hash = await hashPassword('correct-horse-battery-staple')
  assert.equal(await verifyPassword('correct-horse-battery-staple', hash), true)
})

test('a wrong password does not verify', async () => {
  const hash = await hashPassword('correct-horse-battery-staple')

  assert.equal(await verifyPassword('correct-horse-battery-stapl', hash), false)
  assert.equal(await verifyPassword('', hash), false)
  assert.equal(await verifyPassword('Correct-Horse-Battery-Staple', hash), false)
})

test('the same password hashes differently every time', async () => {
  const [a, b] = await Promise.all([hashPassword('same-password'), hashPassword('same-password')])

  // Distinct salts, so identical passwords are not identifiable in a dump and
  // a precomputed rainbow table is useless.
  assert.notEqual(a, b)
  assert.equal(await verifyPassword('same-password', a), true)
  assert.equal(await verifyPassword('same-password', b), true)
})

test('the stored format records the parameters used', async () => {
  const hash = await hashPassword('whatever-password')
  const [scheme, n, r, p, salt, digest] = hash.split('$')

  assert.equal(scheme, 'scrypt')
  assert.equal(Number(n), 16384)
  assert.equal(Number(r), 8)
  assert.equal(Number(p), 1)
  assert.ok(salt.length > 0)
  assert.ok(digest.length > 0)
})

test('the plaintext never appears in the stored hash', async () => {
  const hash = await hashPassword('super-secret-password')
  assert.ok(!hash.includes('super-secret-password'))
})

test('a malformed hash returns false instead of throwing', async () => {
  for (const bad of ['', 'garbage', 'scrypt$only$three', 'bcrypt$1$2$3$4$5', null, undefined]) {
    assert.equal(await verifyPassword('password', bad), false, `should reject ${String(bad)}`)
  }
})

test('fakeVerify always returns false', async () => {
  assert.equal(await fakeVerify(), false)
})

test('an unknown email costs about as much as a real verification', async () => {
  const hash = await hashPassword('a-real-password')

  const time = async (fn) => {
    const started = process.hrtime.bigint()
    await fn()
    return Number(process.hrtime.bigint() - started) / 1e6
  }

  const real = await time(() => verifyPassword('wrong-password', hash))
  const fake = await time(() => fakeVerify())

  // Loose on purpose — this asserts the same order of magnitude, not a precise
  // ratio, because CI machines are noisy. Without fakeVerify the gap would be
  // ~100ms versus microseconds, which this would catch.
  const ratio = Math.max(real, fake) / Math.max(1, Math.min(real, fake))
  assert.ok(ratio < 10, `timing ratio too large: real=${real}ms fake=${fake}ms`)
})
