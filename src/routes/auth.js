import { Router } from 'express'
import { asyncHandler } from '../middleware/errorHandler.js'
import { authenticate } from '../middleware/authenticate.js'
import { rateLimit } from '../middleware/rateLimit.js'
import { validateLogin, validateRegistration, normaliseEmail } from '../lib/validate.js'
import { badRequest } from '../lib/errors.js'
import { config } from '../config.js'

export function createAuthRouter(authService) {
  const router = Router()

  // Keyed on IP *and* email so one attacker cannot lock every account from a
  // shared address, and cannot spray one password across many accounts either.
  const loginLimiter = rateLimit({
    limit: config.rateLimit.login,
    windowSeconds: config.rateLimit.window,
    keyFn: (req) => `${req.ip}:${normaliseEmail(req.body?.email ?? '')}`,
    message: 'Too many login attempts. Try again later.',
  })

  const registerLimiter = rateLimit({
    limit: config.rateLimit.login,
    windowSeconds: config.rateLimit.window,
    message: 'Too many accounts created from this address. Try again later.',
  })

  router.post(
    '/register',
    registerLimiter,
    asyncHandler(async (req, res) => {
      const credentials = validateRegistration(req.body ?? {})
      res.status(201).json(await authService.register(credentials))
    }),
  )

  router.post(
    '/login',
    loginLimiter,
    asyncHandler(async (req, res) => {
      const credentials = validateLogin(req.body ?? {})
      res.json(await authService.login(credentials))
    }),
  )

  router.post(
    '/refresh',
    asyncHandler(async (req, res) => {
      const token = req.body?.refreshToken
      if (typeof token !== 'string' || !token) throw badRequest('refreshToken is required')

      res.json(authService.refresh(token))
    }),
  )

  router.post(
    '/logout',
    asyncHandler(async (req, res) => {
      const token = req.body?.refreshToken
      if (typeof token !== 'string' || !token) throw badRequest('refreshToken is required')

      authService.logout(token)
      // Always 204, whether or not the token existed: a different response for
      // an unknown token would confirm which tokens are real.
      res.status(204).end()
    }),
  )

  router.post(
    '/logout-all',
    authenticate,
    asyncHandler(async (req, res) => {
      res.json(authService.logoutAll(req.auth.userId))
    }),
  )

  // Exposed so tests can clear limiter state between cases.
  router.limiters = { login: loginLimiter, register: registerLimiter }

  return router
}
