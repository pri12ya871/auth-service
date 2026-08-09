import { createApp } from '../src/app.js'
import { createDatabase } from '../src/db/index.js'

/**
 * Boots the real app against a fresh in-memory database on an ephemeral port.
 *
 * Requests go over actual HTTP with `fetch`, so the tests exercise routing,
 * JSON parsing, status codes and the error handler — the parts a service-layer
 * test would quietly skip. No supertest, because Node has both a server and a
 * client built in.
 */
export async function startTestServer() {
  const db = createDatabase(':memory:')
  const app = createApp({ db })

  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s))
  })

  const { port } = server.address()
  const base = `http://127.0.0.1:${port}`

  async function request(method, path, { body, token } = {}) {
    const response = await fetch(`${base}${path}`, {
      method,
      headers: {
        ...(body ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    })

    const text = await response.text()
    return {
      status: response.status,
      headers: response.headers,
      body: text ? JSON.parse(text) : null,
    }
  }

  return {
    base,
    request,
    get: (path, options) => request('GET', path, options),
    post: (path, options) => request('POST', path, options),
    resetLimits() {
      app.locals.limiters.login.reset()
      app.locals.limiters.register.reset()
    },
    async close() {
      app.locals.limiters.login.stop()
      app.locals.limiters.register.stop()
      await new Promise((resolve) => server.close(resolve))
      db.close()
    },
  }
}

let counter = 0
export const uniqueEmail = () => `user${counter++}.${Date.now()}@example.com`
export const PASSWORD = 'correct-horse-battery-staple'
