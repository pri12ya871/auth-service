import { createDatabase } from './index.js'
import { config } from '../config.js'

// The schema is idempotent (CREATE TABLE IF NOT EXISTS), so this is safe to
// re-run. `npm start` applies it too; this exists for deploys that migrate
// as a separate step.
const db = createDatabase()
db.close()

console.log(`Schema applied to ${config.db.file}`)
