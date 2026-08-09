/**
 * Errors carry the status and machine-readable code that the client sees.
 * Anything thrown that is not an AppError is treated as a bug and rendered as a
 * generic 500, so internal messages never leak to callers.
 */
export class AppError extends Error {
  constructor(status, code, message, details) {
    super(message)
    this.name = 'AppError'
    this.status = status
    this.code = code
    this.details = details
  }
}

export const badRequest = (message, details) =>
  new AppError(400, 'BAD_REQUEST', message, details)

export const validationFailed = (details) =>
  new AppError(422, 'VALIDATION_FAILED', 'The request body is invalid', details)

/**
 * Deliberately one message for every authentication failure: unknown email,
 * wrong password, expired token. Distinguishing them tells an attacker which
 * emails are registered.
 */
export const invalidCredentials = () =>
  new AppError(401, 'INVALID_CREDENTIALS', 'Invalid email or password')

export const unauthorized = (message = 'Authentication required') =>
  new AppError(401, 'UNAUTHORIZED', message)

export const forbidden = (message = 'You do not have access to this resource') =>
  new AppError(403, 'FORBIDDEN', message)

export const notFound = (message = 'Resource not found') =>
  new AppError(404, 'NOT_FOUND', message)

export const conflict = (message) => new AppError(409, 'CONFLICT', message)

export const tooManyRequests = (message, retryAfter) => {
  const error = new AppError(429, 'RATE_LIMITED', message)
  error.retryAfter = retryAfter
  return error
}
