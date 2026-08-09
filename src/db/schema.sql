PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  email         TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

-- Emails are stored lowercased and compared through this unique index, so
-- "Priya@x.com" and "priya@x.com" cannot both register. The uniqueness is
-- enforced here rather than by a SELECT-then-INSERT in application code,
-- which races under concurrent signups.
CREATE UNIQUE INDEX IF NOT EXISTS users_email_key ON users (email);

-- One row per issued refresh token.
--
-- Tokens are never stored raw: `token_hash` is a SHA-256 of the value handed to
-- the client, so a database leak does not hand over usable sessions.
--
-- `family_id` ties together every token descended from one login. Rotation marks
-- the old row `rotated_at` and issues a new row in the same family, which is what
-- makes reuse detectable: a token that is presented after it was already rotated
-- can only have come from a copy, so the whole family is revoked.
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  family_id   TEXT NOT NULL,
  token_hash  TEXT NOT NULL,
  issued_at   INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  rotated_at  INTEGER,
  revoked_at  INTEGER,
  revoked_reason TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS refresh_tokens_hash_key ON refresh_tokens (token_hash);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens (user_id);
