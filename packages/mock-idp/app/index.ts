import { serve } from '@hono/node-server'
import { Hono } from 'hono'
import { createHash, randomBytes } from 'node:crypto'
import { exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose'

const app = new Hono()

const issuer = process.env.OIDC_ISSUER ?? 'http://localhost:4000'
const clientId = process.env.OIDC_CLIENT_ID ?? 'pkce-client'
const allowedRedirects = new Set([
  process.env.OIDC_REDIRECT_URI ?? 'http://localhost:3000/callback'
])

const base64url = (input: Buffer | Uint8Array) =>
  Buffer.from(input)
    .toString('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')

const sha256 = (value: string) => createHash('sha256').update(value).digest()

const keyId = base64url(randomBytes(8))
const { publicKey, privateKey } = await generateKeyPair('RS256')
const publicJwk = await exportJWK(publicKey)
publicJwk.kid = keyId
publicJwk.use = 'sig'
publicJwk.alg = 'RS256'

const pendingRequests = new Map<string, {
  clientId: string
  redirectUri: string
  scope: string
  state: string
  nonce: string
  codeChallenge: string
  codeChallengeMethod: string
}>()

const authCodes = new Map<string, {
  clientId: string
  redirectUri: string
  codeChallenge: string
  codeChallengeMethod: string
  nonce: string
  subject: string
  name: string
  email: string
  expiresAt: number
}>()

app.get('/.well-known/openid-configuration', (c) => {
  return c.json({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/jwks`,
    userinfo_endpoint: `${issuer}/userinfo`,
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported: ['openid', 'profile', 'email']
  })
})

app.get('/authorize', (c) => {
  const responseType = c.req.query('response_type')
  const reqClientId = c.req.query('client_id')
  const redirectUri = c.req.query('redirect_uri')
  const scope = c.req.query('scope') ?? ''
  const state = c.req.query('state')
  const nonce = c.req.query('nonce')
  const codeChallenge = c.req.query('code_challenge')
  const codeChallengeMethod = c.req.query('code_challenge_method')

  if (responseType !== 'code') {
    return c.text('Invalid response_type', 400)
  }
  if (!reqClientId || reqClientId !== clientId) {
    return c.text('Invalid client_id', 400)
  }
  if (!redirectUri || !allowedRedirects.has(redirectUri)) {
    return c.text('Invalid redirect_uri', 400)
  }
  if (!scope.includes('openid')) {
    return c.text('Missing openid scope', 400)
  }
  if (!state || !nonce || !codeChallenge || !codeChallengeMethod) {
    return c.text('Missing required parameters', 400)
  }

  const requestId = base64url(randomBytes(16))
  pendingRequests.set(requestId, {
    clientId: reqClientId,
    redirectUri,
    scope,
    state,
    nonce,
    codeChallenge,
    codeChallengeMethod
  })

  return c.html(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Mock IdP Login</title>
    <style>
      body { font-family: ui-sans-serif, system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; height: 100vh; }
      .card { background: #111827; padding: 2rem; border-radius: 12px; width: 360px; box-shadow: 0 10px 30px rgba(0,0,0,0.3); }
      label { display: block; margin-bottom: 0.25rem; font-size: 0.9rem; }
      input { width: 100%; padding: 0.6rem; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #e2e8f0; }
      button { margin-top: 1rem; width: 100%; padding: 0.7rem; border: none; border-radius: 8px; background: #38bdf8; color: #0f172a; font-weight: 600; cursor: pointer; }
      .hint { margin-top: 1rem; font-size: 0.8rem; color: #94a3b8; }
    </style>
  </head>
  <body>
    <div class="card">
      <h2>Mock Login</h2>
      <p>Authorize access to the demo client.</p>
      <form method="POST" action="/login">
        <input type="hidden" name="request_id" value="${requestId}" />
        <label for="username">Username</label>
        <input id="username" name="username" placeholder="demo" />
        <label for="password">Password</label>
        <input id="password" name="password" type="password" placeholder="password" />
        <button type="submit">Sign in</button>
      </form>
      <div class="hint">Tip: use demo / password</div>
    </div>
  </body>
</html>`)
})

app.post('/login', async (c) => {
  const body = await c.req.parseBody()
  const requestId = body.request_id
  const username = body.username
  const password = body.password

  if (typeof requestId !== 'string') {
    return c.text('Missing request', 400)
  }
  const request = pendingRequests.get(requestId)
  if (!request) {
    return c.text('Invalid request', 400)
  }

  if (username !== 'demo' || password !== 'password') {
    return c.html(`<!doctype html><html><body><p>Invalid credentials.</p><a href="/authorize?response_type=code&client_id=${request.clientId}&redirect_uri=${encodeURIComponent(request.redirectUri)}&scope=${encodeURIComponent(request.scope)}&state=${encodeURIComponent(request.state)}&nonce=${encodeURIComponent(request.nonce)}&code_challenge=${encodeURIComponent(request.codeChallenge)}&code_challenge_method=${encodeURIComponent(request.codeChallengeMethod)}">Try again</a></body></html>`, 401)
  }

  pendingRequests.delete(requestId)

  const code = base64url(randomBytes(32))
  authCodes.set(code, {
    clientId: request.clientId,
    redirectUri: request.redirectUri,
    codeChallenge: request.codeChallenge,
    codeChallengeMethod: request.codeChallengeMethod,
    nonce: request.nonce,
    subject: 'user-123',
    name: 'Demo User',
    email: 'demo@example.com',
    expiresAt: Date.now() + 60_000
  })

  const redirect = new URL(request.redirectUri)
  redirect.searchParams.set('code', code)
  redirect.searchParams.set('state', request.state)

  return c.redirect(redirect.toString())
})

app.post('/token', async (c) => {
  const body = await c.req.parseBody()
  const grantType = body.grant_type
  const code = body.code
  const redirectUri = body.redirect_uri
  const reqClientId = body.client_id
  const codeVerifier = body.code_verifier

  if (grantType !== 'authorization_code') {
    return c.json({ error: 'unsupported_grant_type' }, 400)
  }
  if (typeof code !== 'string' || typeof redirectUri !== 'string' || typeof reqClientId !== 'string' || typeof codeVerifier !== 'string') {
    return c.json({ error: 'invalid_request' }, 400)
  }

  const stored = authCodes.get(code)
  if (!stored) {
    return c.json({ error: 'invalid_grant' }, 400)
  }
  if (Date.now() > stored.expiresAt) {
    authCodes.delete(code)
    return c.json({ error: 'expired_code' }, 400)
  }
  if (stored.clientId !== reqClientId || stored.redirectUri !== redirectUri) {
    return c.json({ error: 'invalid_grant' }, 400)
  }

  const expectedChallenge = stored.codeChallengeMethod === 'S256'
    ? base64url(sha256(codeVerifier))
    : codeVerifier

  if (expectedChallenge !== stored.codeChallenge) {
    return c.json({ error: 'invalid_code_verifier' }, 400)
  }

  authCodes.delete(code)

  const now = Math.floor(Date.now() / 1000)
  const expiresIn = 300

  const idToken = await new SignJWT({
    sub: stored.subject,
    name: stored.name,
    email: stored.email,
    nonce: stored.nonce
  })
    .setProtectedHeader({ alg: 'RS256', kid: keyId })
    .setIssuedAt(now)
    .setIssuer(issuer)
    .setAudience(stored.clientId)
    .setExpirationTime(now + expiresIn)
    .sign(privateKey)

  const accessToken = await new SignJWT({
    sub: stored.subject,
    scope: 'openid profile email'
  })
    .setProtectedHeader({ alg: 'RS256', kid: keyId })
    .setIssuedAt(now)
    .setIssuer(issuer)
    .setAudience(stored.clientId)
    .setExpirationTime(now + expiresIn)
    .sign(privateKey)

  return c.json({
    token_type: 'Bearer',
    expires_in: expiresIn,
    id_token: idToken,
    access_token: accessToken
  })
})

app.get('/jwks', (c) => {
  return c.json({ keys: [publicJwk] })
})

app.get('/userinfo', async (c) => {
  const auth = c.req.header('authorization')
  if (!auth?.startsWith('Bearer ')) {
    return c.json({ error: 'missing_token' }, 401)
  }
  const token = auth.slice(7)
  try {
    const { payload } = await jwtVerify(token, publicKey, { issuer, audience: clientId })
    return c.json({ sub: payload.sub, name: payload.name, email: payload.email })
  } catch {
    return c.json({ error: 'invalid_token' }, 401)
  }
})

serve({
  fetch: app.fetch,
  port: 4000
}, (info) => {
  console.log(`Mock IdP running on http://localhost:${info.port}`)
})
