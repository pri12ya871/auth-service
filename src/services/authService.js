import { randomUUID } from 'node:crypto'
import { config } from '../config.js'
import { signToken } from '../lib/jwt.js'
import { hashPassword, verifyPassword, fakeVerify } from '../lib/password.js'
import { generateRefreshToken, hashRefreshToken } from '../lib/refreshTokens.js'
import { conflict, invalidCredentials, unauthorized } from '../lib/errors.js'

const now = () => Math.floor(Date.now() / 1000)

/**
 * All authentication logic, taking its database as an argument so tests can hand
 * it an in-memory one. Everything here is parameterised SQL; no value from a
 * request is ever interpolated into a statement.
 */
export function createAuthService(db) {
  const statements = {
    insertUser: db.prepare(
      `INSERT INTO users (id, email, password_hash, role, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ),
    findUserByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
    findUserById: db.prepare('SELECT * FROM users WHERE id = ?'),

    insertToken: db.prepare(
      `INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, issued_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ),
    findToken: db.prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?'),
    markRotated: db.prepare('UPDATE refresh_tokens SET rotated_at = ? WHERE id = ?'),
    revokeToken: db.prepare(
      `UPDATE refresh_tokens SET revoked_at = ?, revoked_reason = ?
       WHERE id = ? AND revoked_at IS NULL`,
    ),
    revokeFamily: db.prepare(
      `UPDATE refresh_tokens SET revoked_at = ?, revoked_reason = ?
       WHERE family_id = ? AND revoked_at IS NULL`,
    ),
    revokeAllForUser: db.prepare(
      `UPDATE refresh_tokens SET revoked_at = ?, revoked_reason = ?
       WHERE user_id = ? AND revoked_at IS NULL`,
    ),
    countActiveSessions: db.prepare(
      `SELECT COUNT(*) AS count FROM refresh_tokens
       WHERE user_id = ? AND revoked_at IS NULL AND rotated_at IS NULL AND expires_at > ?`,
    ),
  }

  function issueRefreshToken(userId, familyId) {
    const token = generateRefreshToken()
    const issuedAt = now()

    statements.insertToken.run(
      randomUUID(),
      userId,
      familyId,
      hashRefreshToken(token),
      issuedAt,
      issuedAt + config.refresh.ttl,
    )

    return token
  }

  function issueAccessToken(user) {
    return signToken(
      { sub: user.id, email: user.email, role: user.role },
      config.jwt.secret,
      { expiresIn: config.jwt.accessTtl, issuer: config.jwt.issuer },
    )
  }

  function session(user, refreshToken) {
    return {
      user: publicUser(user),
      accessToken: issueAccessToken(user),
      refreshToken,
      tokenType: 'Bearer',
      expiresIn: config.jwt.accessTtl,
    }
  }

  return {
    async register({ email, password }) {
      const timestamp = now()
      const user = {
        id: randomUUID(),
        email,
        password_hash: await hashPassword(password),
        role: 'user',
      }

      try {
        statements.insertUser.run(
          user.id,
          user.email,
          user.password_hash,
          user.role,
          timestamp,
          timestamp,
        )
      } catch (error) {
        // The unique index is the arbiter, not a prior SELECT: two simultaneous
        // signups for the same address both pass a check-then-insert, and only
        // the constraint stops the second one.
        if (String(error.message).includes('UNIQUE')) {
          throw conflict('An account with that email already exists')
        }
        throw error
      }

      return session(user, issueRefreshToken(user.id, randomUUID()))
    },

    async login({ email, password }) {
      const user = statements.findUserByEmail.get(email)

      // No early return for an unknown email: the fake verification keeps the
      // response time indistinguishable from a wrong password.
      const ok = user ? await verifyPassword(password, user.password_hash) : await fakeVerify()
      if (!ok) throw invalidCredentials()

      // A fresh family per login, so revoking one device leaves the others alone.
      return session(user, issueRefreshToken(user.id, randomUUID()))
    },

    /**
     * Rotation with reuse detection.
     *
     * Every refresh invalidates the token it was called with and issues a
     * replacement in the same family. A token that arrives already rotated
     * therefore cannot have come from the legitimate client — it kept only the
     * newest one — so it is evidence that a copy leaked. The response to that is
     * to revoke the entire family, logging out the attacker *and* the real user,
     * because there is no way to tell which of the two is presenting it.
     */
    refresh(presentedToken) {
      const record = statements.findToken.get(hashRefreshToken(presentedToken ?? ''))
      if (!record) throw unauthorized('Invalid refresh token')

      const timestamp = now()

      if (record.rotated_at !== null) {
        statements.revokeFamily.run(timestamp, 'reuse_detected', record.family_id)
        throw unauthorized('Refresh token reuse detected; all sessions revoked')
      }

      if (record.revoked_at !== null) throw unauthorized('Refresh token revoked')
      if (record.expires_at <= timestamp) throw unauthorized('Refresh token expired')

      const user = statements.findUserById.get(record.user_id)
      if (!user) throw unauthorized('Invalid refresh token')

      statements.markRotated.run(timestamp, record.id)
      return session(user, issueRefreshToken(user.id, record.family_id))
    },

    /** Ends one session. Unknown tokens return quietly — logout is not an oracle. */
    logout(presentedToken) {
      const record = statements.findToken.get(hashRefreshToken(presentedToken ?? ''))
      if (!record) return { revoked: 0 }

      statements.revokeFamily.run(now(), 'logout', record.family_id)
      return { revoked: 1 }
    },

    /** Ends every session for a user — the "sign out everywhere" button. */
    logoutAll(userId) {
      const result = statements.revokeAllForUser.run(now(), 'logout_all', userId)
      return { revoked: Number(result.changes ?? 0) }
    },

    activeSessionCount(userId) {
      return statements.countActiveSessions.get(userId, now())?.count ?? 0
    },

    findUserById: (id) => statements.findUserById.get(id),
    findUserByEmail: (email) => statements.findUserByEmail.get(email),
  }
}

/** Strips the password hash. Nothing else in the app may serialise a user row. */
export function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
  }
}
