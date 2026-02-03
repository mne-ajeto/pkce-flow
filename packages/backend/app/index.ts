import { serve } from '@hono/node-server'
import { Hono } from 'hono'
import { createRemoteJWKSet, jwtVerify } from 'jose'

const app = new Hono()

const issuer = process.env.OIDC_ISSUER ?? 'http://localhost:4000'
const audience = process.env.OIDC_AUDIENCE ?? 'pkce-client'
const jwksUrl = process.env.OIDC_JWKS_URL ?? `${issuer}/jwks`

const jwks = createRemoteJWKSet(new URL(jwksUrl))

app.get('/', (c) => c.text('Backend is up'))

app.use('/data', async (c, next) => {
  const auth = c.req.header('authorization')
  if (!auth?.startsWith('Bearer ')) {
    return c.json({ error: 'missing_token' }, 401)
  }

  const token = auth.slice(7)
  try {
    const { payload } = await jwtVerify(token, jwks, { issuer, audience })
    c.set('jwt', payload)
    await next()
  } catch {
    return c.json({ error: 'invalid_token' }, 401)
  }
})

app.get('/data', (c) => {
  const payload = c.get('jwt') as { sub?: string; scope?: string }
  return c.json({
    message: 'Protected data from backend',
    subject: payload?.sub,
    scope: payload?.scope
  })
})

serve({
  fetch: app.fetch,
  port: 5000
}, (info) => {
  console.log(`Server is running on http://localhost:${info.port}`)
})
