import { Router } from 'express'
import { asyncHandler } from '../middleware/errorHandler.js'
import { authenticate, requireRole } from '../middleware/authenticate.js'
import { publicUser } from '../services/authService.js'
import { notFound } from '../lib/errors.js'

export function createUserRouter(authService, db) {
  const router = Router()

  const listUsers = db.prepare(
    'SELECT id, email, role, created_at FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?',
  )
  const countUsers = db.prepare('SELECT COUNT(*) AS count FROM users')

  router.get(
    '/me',
    authenticate,
    asyncHandler(async (req, res) => {
      // Read through to the database rather than trusting the token's claims:
      // a role changed five minutes ago is still stale inside a live access
      // token, and this endpoint is where people expect the truth.
      const user = authService.findUserById(req.auth.userId)
      if (!user) throw notFound('User no longer exists')

      res.json({
        user: publicUser(user),
        activeSessions: authService.activeSessionCount(user.id),
      })
    }),
  )

  router.get(
    '/',
    authenticate,
    requireRole('admin'),
    asyncHandler(async (req, res) => {
      const limit = Math.min(Number.parseInt(req.query.limit, 10) || 20, 100)
      const offset = Math.max(Number.parseInt(req.query.offset, 10) || 0, 0)

      res.json({
        users: listUsers.all(limit, offset),
        total: countUsers.get().count,
        limit,
        offset,
      })
    }),
  )

  return router
}
