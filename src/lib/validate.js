import { validationFailed } from './errors.js'

// Deliberately permissive. Email syntax rules are notoriously subtle, and the
// only reliable proof that an address exists is sending mail to it — so this
// rejects the obviously broken and leaves the rest to verification.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

const MIN_PASSWORD = 10
const MAX_PASSWORD = 200

// Length beats composition rules: "correct horse battery staple" is stronger
// than "P@ss1!" and easier to remember, so there is no symbol requirement here.
export function validateRegistration({ email, password }) {
  const errors = {}

  if (typeof email !== 'string' || !EMAIL.test(email.trim())) {
    errors.email = 'A valid email address is required'
  }

  if (typeof password !== 'string' || password.length < MIN_PASSWORD) {
    errors.password = `Password must be at least ${MIN_PASSWORD} characters`
  } else if (password.length > MAX_PASSWORD) {
    // Unbounded input into a memory-hard KDF is a denial-of-service vector.
    errors.password = `Password must be at most ${MAX_PASSWORD} characters`
  }

  if (Object.keys(errors).length) throw validationFailed(errors)

  return { email: normaliseEmail(email), password }
}

export function validateLogin({ email, password }) {
  const errors = {}
  if (typeof email !== 'string' || !email.trim()) errors.email = 'Email is required'
  if (typeof password !== 'string' || !password) errors.password = 'Password is required'

  if (Object.keys(errors).length) throw validationFailed(errors)

  return { email: normaliseEmail(email), password }
}

export const normaliseEmail = (email) => String(email).trim().toLowerCase()
