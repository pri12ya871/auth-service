import { DatabaseSync } from 'node:sqlite'
import { readFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { config } from '../config.js'

const here = dirname(fileURLToPath(import.meta.url))
const SCHEMA = readFileSync(resolve(here, 'schema.sql'), 'utf8')

/**
 * Opens a database and applies the schema.
 *
 * `node:sqlite` ships with Node, so there is no native module to compile and no
 * database server to run — the whole service is `npm install && npm start`.
 * Tests pass ':memory:' to get an isolated database per run.
 */
export function createDatabase(file = config.db.file) {
  if (file !== ':memory:') {
    mkdirSync(dirname(resolve(file)), { recursive: true })
  }

  const db = new DatabaseSync(file)
  db.exec(SCHEMA)
  return db
}

let shared = null

/** The process-wide connection. SQLite is fine with one; it serialises writes. */
export function getDatabase() {
  if (!shared) shared = createDatabase()
  return shared
}

export function closeDatabase() {
  if (shared) {
    shared.close()
    shared = null
  }
}
