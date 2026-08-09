import { createApp } from './app.js'
import { config } from './config.js'
import { getDatabase, closeDatabase } from './db/index.js'

const db = getDatabase() // also applies the schema
const app = createApp({ db })

const server = app.listen(config.port, () => {
  console.log(`auth-service listening on http://localhost:${config.port} (${config.env})`)
})

// Stop accepting connections, let in-flight requests finish, then close the
// database. Exiting immediately would drop responses that were nearly done.
function shutdown(signal) {
  console.log(`${signal} received, shutting down`)

  server.close(() => {
    closeDatabase()
    process.exit(0)
  })

  // A client holding a keep-alive connection open should not block the deploy.
  setTimeout(() => {
    console.error('Forcing shutdown after timeout')
    process.exit(1)
  }, 10_000).unref()
}

process.on('SIGTERM', () => shutdown('SIGTERM'))
process.on('SIGINT', () => shutdown('SIGINT'))
