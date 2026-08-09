import express from 'express'
import { createAuthService } from './services/authService.js'
import { createAuthRouter } from './routes/auth.js'
import { createUserRouter } from './routes/users.js'
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js'
import { getDatabase } from './db/index.js'

/**
 * Builds the app around a database handle. Tests pass an in-memory one, so the
 * whole HTTP surface can be exercised without touching disk or a real server.
 */
export function createApp({ db = getDatabase() } = {}) {
  const app = express()
  const authService = createAuthService(db)

  // Behind a proxy (Render, nginx) req.ip is the proxy without this, which would
  // collapse every client into a single rate-limit bucket.
  app.set('trust proxy', 1)
  app.disable('x-powered-by')

  // A password field has no business being megabytes long.
  app.use(express.json({ limit: '16kb' }))

  app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff')
    res.set('Referrer-Policy', 'no-referrer')
    next()
  })

  app.get('/health', (req, res) => {
    try {
      db.prepare('SELECT 1').get()
      res.json({ status: 'ok', database: 'up' })
    } catch {
      res.status(503).json({ status: 'degraded', database: 'down' })
    }
  })

  const authRouter = createAuthRouter(authService)
  app.use('/api/auth', authRouter)
  app.use('/api/users', createUserRouter(authService, db))

  app.use(notFoundHandler)
  app.use(errorHandler)

  app.locals.authService = authService
  app.locals.limiters = authRouter.limiters

  return app
}
