import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = new Hono();

const issuer = process.env.OIDC_ISSUER ?? "http://localhost:4000";
const clientId = process.env.OIDC_CLIENT_ID ?? "pkce-client";
const redirectUri =
  process.env.OIDC_REDIRECT_URI ?? "http://localhost:3000/callback";
const jwksUrl = process.env.OIDC_JWKS_URL ?? `${issuer}/jwks`;
const backendUrl = process.env.BACKEND_URL ?? "http://localhost:5000";

const sessionCookieName = "bff_session";
const pendingAuth = new Map<
  string,
  { codeVerifier: string; nonce: string; createdAt: number }
>();
const sessions = new Map<
  string,
  {
    id: string;
    user: { sub: string; name?: string; email?: string };
    accessToken: string;
    idToken: string;
    expiresAt: number;
  }
>();

const jwks = createRemoteJWKSet(new URL(jwksUrl));

const base64url = (input: Buffer | Uint8Array) =>
  Buffer.from(input)
    .toString("base64")
    .replace(/=+$/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

const createCodeVerifier = () => base64url(randomBytes(32));
const createCodeChallenge = (verifier: string) =>
  base64url(createHash("sha256").update(verifier).digest());
const createState = () => base64url(randomBytes(16));
const createNonce = () => base64url(randomBytes(16));

const getSession = (sessionId: string | undefined) => {
  if (!sessionId) return null;
  const session = sessions.get(sessionId);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    sessions.delete(sessionId);
    return null;
  }
  return session;
};

app.use("*", cors({ origin: "http://localhost:5173", credentials: true }));

app.get("/login", (c) => {
  const codeVerifier = createCodeVerifier();
  const codeChallenge = createCodeChallenge(codeVerifier);
  const state = createState();
  const nonce = createNonce();

  pendingAuth.set(state, { codeVerifier, nonce, createdAt: Date.now() });

  const authorizeUrl = new URL(`${issuer}/authorize`);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", clientId);
  authorizeUrl.searchParams.set("redirect_uri", redirectUri);
  authorizeUrl.searchParams.set("scope", "openid profile email");
  authorizeUrl.searchParams.set("state", state);
  authorizeUrl.searchParams.set("nonce", nonce);
  authorizeUrl.searchParams.set("code_challenge", codeChallenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");

  return c.redirect(authorizeUrl.toString());
});

app.get("/callback", async (c) => {
  const code = c.req.query("code");
  const state = c.req.query("state");
  const error = c.req.query("error");

  if (error) {
    return c.text(`Authorization error: ${error}`, 400);
  }

  if (!code || !state) {
    return c.text("Missing code or state", 400);
  }

  const request = pendingAuth.get(state);
  if (!request) {
    return c.text("Invalid state", 400);
  }
  pendingAuth.delete(state);

  const tokenResponse = await fetch(`${issuer}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: request.codeVerifier,
    }),
  });

  if (!tokenResponse.ok) {
    const text = await tokenResponse.text();
    return c.text(`Token exchange failed: ${text}`, 400);
  }

  const tokens = (await tokenResponse.json()) as {
    id_token: string;
    access_token: string;
    token_type: string;
    expires_in: number;
  };

  const { payload } = await jwtVerify(tokens.id_token, jwks, {
    issuer,
    audience: clientId,
  });

  if (payload.nonce !== request.nonce) {
    return c.text("Invalid nonce", 400);
  }

  const sessionId = randomUUID();
  const expiresAt = Date.now() + tokens.expires_in * 1000;
  sessions.set(sessionId, {
    id: sessionId,
    user: {
      sub: String(payload.sub ?? ""),
      name: payload.name as string | undefined,
      email: payload.email as string | undefined,
    },
    accessToken: tokens.access_token,
    idToken: tokens.id_token,
    expiresAt,
  });

  setCookie(c, sessionCookieName, sessionId, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: tokens.expires_in,
  });

  return c.redirect("http://localhost:5173");
});

app.get("/session", (c) => {
  const session = getSession(getCookie(c, sessionCookieName));
  if (!session) {
    return c.json({ authenticated: false }, 401);
  }
  return c.json({ authenticated: true, user: session.user });
});

app.post("/logout", (c) => {
  const sessionId = getCookie(c, sessionCookieName);
  if (sessionId) {
    sessions.delete(sessionId);
  }
  deleteCookie(c, sessionCookieName, { path: "/" });
  return c.json({ ok: true });
});

app.get("/api/data", async (c) => {
  const session = getSession(getCookie(c, sessionCookieName));
  if (!session) {
    return c.json({ error: "Not authenticated" }, 401);
  }

  const response = await fetch(`${backendUrl}/data`, {
    headers: {
      authorization: `Bearer ${session.accessToken}`,
    },
  });

  const body = await response.text();
  return new Response(body, {
    status: response.status,
    headers: {
      "content-type":
        response.headers.get("content-type") ?? "application/json",
    },
  });
});

serve(
  {
    fetch: app.fetch,
    port: 3000,
  },
  (info) => {
    console.log(`BFF is running on http://localhost:${info.port}`);
  },
);
