import { verifyToken, TokenError } from '../lib/jwt.js'
import { config } from '../config.js'
import { unauthorized, forbidden } from '../lib/errors.js'

/**
 * Verifies the bearer token and attaches the claims to `req.auth`.
 *
 * No database lookup: that is the trade an access token makes. It is trusted for
 * its whole lifetime, which is why the lifetime is 15 minutes and why anything
 * that must take effect immediately — a ban, a role change — has to invalidate
 * refresh tokens and wait out the access token, or check the database itself.
 */
export function authenticate(req, res, next) {
  const header = req.get('authorization') ?? ''
  const [scheme, token] = header.split(' ')

  if (scheme?.toLowerCase() !== 'bearer' || !token) {
    return next(unauthorized('Missing bearer token'))
  }

  try {
    const claims = verifyToken(token, config.jwt.secret, { issuer: config.jwt.issuer })
    req.auth = { userId: claims.sub, email: claims.email, role: claims.role }
    return next()
  } catch (error) {
    if (error instanceof TokenError) return next(unauthorized(error.message))
    return next(error)
  }
}

/** Route guard for roles. Must be mounted after `authenticate`. */
export function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.auth) return next(unauthorized())
    if (!roles.includes(req.auth.role)) return next(forbidden())
    return next()
  }
}
