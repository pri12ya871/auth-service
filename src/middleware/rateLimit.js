import { tooManyRequests } from '../lib/errors.js'

/**
 * A fixed-window limiter held in memory.
 *
 * Honest about its limits: per-process state means N instances allow N times the
 * requests, and a fixed window lets a burst straddle the boundary. Redis and a
 * sliding window fix both, and this service deliberately has no Redis — the
 * point is to blunt online password guessing, which it does.
 */
export function rateLimit({ limit, windowSeconds, keyFn = (req) => req.ip, message }) {
  const hits = new Map()
  const windowMs = windowSeconds * 1000

  // Entries are only removed when their key is next seen, so a sweep is needed
  // to stop one-off IPs accumulating for the lifetime of the process.
  const sweep = setInterval(() => {
    const cutoff = Date.now()
    for (const [key, entry] of hits) {
      if (entry.resetAt <= cutoff) hits.delete(key)
    }
  }, windowMs)

  // Do not hold the event loop open for a housekeeping timer.
  sweep.unref?.()

  const middleware = (req, res, next) => {
    const key = keyFn(req)
    const timestamp = Date.now()
    const entry = hits.get(key)

    if (!entry || entry.resetAt <= timestamp) {
      hits.set(key, { count: 1, resetAt: timestamp + windowMs })
      return next()
    }

    entry.count += 1

    if (entry.count > limit) {
      const retryAfter = Math.ceil((entry.resetAt - timestamp) / 1000)
      return next(tooManyRequests(message ?? 'Too many requests', retryAfter))
    }

    return next()
  }

  middleware.reset = () => hits.clear()
  middleware.stop = () => clearInterval(sweep)
  return middleware
}
