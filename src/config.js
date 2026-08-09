import process from 'node:process'

// Node can read .env itself since v22, so there is no dotenv dependency here.
// A missing file is fine: real deployments set real environment variables.
try {
  process.loadEnvFile()
} catch {
  /* no .env file — fall through to the process environment */
}

const DEFAULT_SECRET = 'dev-secret-change-me'

function int(name, fallback) {
  const raw = process.env[name]
  if (raw === undefined || raw === '') return fallback

  const value = Number.parseInt(raw, 10)
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer, got "${raw}"`)
  }
  return value
}

const env = process.env.NODE_ENV ?? 'development'
const secret = process.env.JWT_SECRET ?? DEFAULT_SECRET

// Refusing to boot beats running production on a secret that is published in a
// README. This is a startup crash on purpose, not something to make configurable.
if (env === 'production' && (secret === DEFAULT_SECRET || secret.length < 32)) {
  throw new Error(
    'JWT_SECRET must be set to a random value of at least 32 characters in production',
  )
}

export const config = {
  env,
  port: int('PORT', 4000),
  isProduction: env === 'production',

  jwt: {
    secret,
    issuer: 'auth-service',
    accessTtl: int('ACCESS_TOKEN_TTL', 900),
  },

  refresh: {
    ttl: int('REFRESH_TOKEN_TTL', 60 * 60 * 24 * 14),
  },

  db: {
    file: process.env.DATABASE_FILE ?? './data/auth.db',
  },

  rateLimit: {
    login: int('LOGIN_RATE_LIMIT', 10),
    window: int('LOGIN_RATE_WINDOW', 900),
  },
}
