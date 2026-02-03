import type { Route } from "./+types/home";
import { useEffect, useState } from "react";

export function meta({}: Route.MetaArgs) {
  return [
    { title: "PKCE Flow Demo" },
    { name: "description", content: "OIDC Authorization Code + PKCE demo" },
  ];
}

export default function Home() {
  const [status, setStatus] = useState<"loading" | "anonymous" | "authenticated">(
    "loading"
  );
  const [user, setUser] = useState<{ sub: string; name?: string; email?: string } | null>(
    null
  );
  const [apiResult, setApiResult] = useState<string>("");

  useEffect(() => {
    let cancelled = false;
    async function loadSession() {
      try {
        const res = await fetch("/session", { credentials: "include" });
        if (!res.ok) {
          if (!cancelled) {
            setStatus("anonymous");
            setUser(null);
          }
          return;
        }
        const data = (await res.json()) as {
          authenticated: boolean;
          user: { sub: string; name?: string; email?: string };
        };
        if (!cancelled) {
          setStatus("authenticated");
          setUser(data.user);
        }
      } catch {
        if (!cancelled) {
          setStatus("anonymous");
          setUser(null);
        }
      }
    }
    loadSession();
    return () => {
      cancelled = true;
    };
  }, []);

  async function callApi() {
    setApiResult("Loading...");
    const res = await fetch("/api/data", { credentials: "include" });
    const text = await res.text();
    setApiResult(text);
  }

  async function logout() {
    await fetch("/logout", { method: "POST", credentials: "include" });
    setStatus("anonymous");
    setUser(null);
    setApiResult("");
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto max-w-3xl px-6 py-16">
        <h1 className="text-4xl font-semibold">OIDC PKCE Flow</h1>
        <p className="mt-3 text-slate-300">
          This SPA talks to a BFF that runs the Authorization Code + PKCE flow with
          a mock IdP.
        </p>

        <section className="mt-10 rounded-xl border border-slate-800 bg-slate-900/50 p-6">
          <h2 className="text-xl font-semibold">Session</h2>
          <p className="mt-2 text-slate-300">
            Status:{" "}
            <span className="font-medium text-slate-100">{status}</span>
          </p>
          {user && (
            <div className="mt-3 text-slate-300">
              <div>sub: {user.sub}</div>
              {user.name && <div>name: {user.name}</div>}
              {user.email && <div>email: {user.email}</div>}
            </div>
          )}

          <div className="mt-5 flex flex-wrap gap-3">
            <a
              className="rounded-lg bg-sky-400 px-4 py-2 font-semibold text-slate-900"
              href="/login"
            >
              Login
            </a>
            <button
              className="rounded-lg border border-slate-700 px-4 py-2 text-slate-100"
              onClick={callApi}
            >
              Call Protected API
            </button>
            <button
              className="rounded-lg border border-slate-700 px-4 py-2 text-slate-100"
              onClick={logout}
            >
              Logout
            </button>
          </div>

          {apiResult && (
            <pre className="mt-4 overflow-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-200">
              {apiResult}
            </pre>
          )}
        </section>
      </div>
    </main>
  );
}
