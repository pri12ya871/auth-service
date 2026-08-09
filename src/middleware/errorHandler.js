import { AppError } from '../lib/errors.js'
import { config } from '../config.js'

/** Wraps async routes so a rejected promise reaches the error handler. */
export const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next)

export function notFoundHandler(req, res) {
  res.status(404).json({
    error: { code: 'NOT_FOUND', message: `Cannot ${req.method} ${req.path}` },
  })
}

// eslint-disable-next-line no-unused-vars -- Express identifies handlers by arity
export function errorHandler(error, req, res, next) {
  if (error instanceof AppError) {
    if (error.retryAfter) res.set('Retry-After', String(error.retryAfter))

    return res.status(error.status).json({
      error: {
        code: error.code,
        message: error.message,
        ...(error.details ? { details: error.details } : {}),
      },
    })
  }

  // Malformed JSON is a client error, but express.json() throws a SyntaxError
  // that would otherwise be reported as a server fault.
  if (error instanceof SyntaxError && 'body' in error) {
    return res.status(400).json({
      error: { code: 'BAD_REQUEST', message: 'Request body is not valid JSON' },
    })
  }

  // Anything unrecognised is a bug. It is logged in full and answered with a
  // generic message, because stack traces and driver errors leak schema details.
  console.error('Unhandled error:', error)

  return res.status(500).json({
    error: {
      code: 'INTERNAL_ERROR',
      message: 'Something went wrong',
      ...(config.isProduction ? {} : { detail: error.message }),
    },
  })
}
