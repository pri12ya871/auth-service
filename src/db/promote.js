import process from 'node:process'
import { getDatabase, closeDatabase } from './index.js'
import { normaliseEmail } from '../lib/validate.js'

/**
 * Promotes a user to admin from the command line.
 *
 * Deliberately not an HTTP endpoint. Any route that grants admin is a route an
 * attacker can try to reach; making the first admin a deployment action instead
 * means privilege escalation needs shell access to the box, not a request.
 *
 *   npm run promote -- someone@example.com
 */
const [, , rawEmail, role = 'admin'] = process.argv

if (!rawEmail) {
  console.error('Usage: npm run promote -- <email> [role]')
  process.exit(1)
}

if (!['user', 'admin'].includes(role)) {
  console.error(`Role must be "user" or "admin", got "${role}"`)
  process.exit(1)
}

const db = getDatabase()
const email = normaliseEmail(rawEmail)

const result = db
  .prepare('UPDATE users SET role = ?, updated_at = ? WHERE email = ?')
  .run(role, Math.floor(Date.now() / 1000), email)

if (Number(result.changes) === 0) {
  console.error(`No user found with email ${email}`)
  closeDatabase()
  process.exit(1)
}

console.log(`${email} is now ${role}`)

// Existing access tokens still carry the old role until they expire. Revoking
// refresh tokens forces a fresh login, so the change takes effect within one
// access-token lifetime rather than lingering for a full refresh window.
const revoked = db
  .prepare(
    `UPDATE refresh_tokens SET revoked_at = ?, revoked_reason = 'role_changed'
     WHERE user_id = (SELECT id FROM users WHERE email = ?) AND revoked_at IS NULL`,
  )
  .run(Math.floor(Date.now() / 1000), email)

console.log(`Revoked ${Number(revoked.changes)} active session(s) so the new role takes effect`)
closeDatabase()
