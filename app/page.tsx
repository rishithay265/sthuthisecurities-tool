"use client";

import { useState } from "react";
import Report from "@/components/Report";

export default function Home() {
  const [form, setForm] = useState({
    url: "",
    login: "",
    password: "",
    login2: "",
    password2: "",
    operator: "",
  });
  const [authorized, setAuthorized] = useState(false);
  const [showSecond, setShowSecond] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<any>(null);

  const upd = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [k]: e.target.value });

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setReport(null);
    if (!authorized) {
      setError("You must confirm authorization before running an assessment.");
      return;
    }
    setLoading(true);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...form, authorized }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || data.error || `Request failed (${res.status})`);
      } else {
        setReport(data);
      }
    } catch {
      setError("Network error contacting the assessment engine.");
    } finally {
      setLoading(false);
    }
  }

  if (report) {
    return (
      <div className="space-y-6">
        <button
          onClick={() => setReport(null)}
          className="no-print text-sm text-accent hover:underline"
        >
          ← New assessment
        </button>
        <Report data={report} />
      </div>
    );
  }

  return (
    <div className="max-w-2xl mx-auto">
      <div className="mb-8">
        <h1 className="text-3xl font-semibold tracking-tight">Run an authorized assessment</h1>
        <p className="text-info mt-2 text-sm leading-relaxed">
          Provide the target URL and a test login. A swarm of agents maps the application,
          tests its security controls, and returns a verified, senior-grade report —
          proof, not maybes. Scope is pinned to the target and enforced fail-closed.
        </p>
      </div>

      <form onSubmit={submit} className="card p-6 space-y-5">
        <div>
          <label className="label">Target URL</label>
          <input className="input" placeholder="https://app.example.com" value={form.url}
            onChange={upd("url")} required />
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="label">Login ID</label>
            <input className="input" placeholder="alice@example.com" value={form.login}
              onChange={upd("login")} autoComplete="off" />
          </div>
          <div>
            <label className="label">Password</label>
            <input className="input" type="password" placeholder="••••••••" value={form.password}
              onChange={upd("password")} autoComplete="off" />
          </div>
        </div>

        <button type="button" onClick={() => setShowSecond(!showSecond)}
          className="text-xs text-accent hover:underline">
          {showSecond ? "− Remove" : "+ Add"} a second identity (enables access-control / BOLA testing)
        </button>

        {showSecond && (
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="label">2nd Login ID</label>
              <input className="input" placeholder="bob@example.com" value={form.login2}
                onChange={upd("login2")} autoComplete="off" />
            </div>
            <div>
              <label className="label">2nd Password</label>
              <input className="input" type="password" placeholder="••••••••" value={form.password2}
                onChange={upd("password2")} autoComplete="off" />
            </div>
          </div>
        )}

        <div>
          <label className="label">Operator (for the report byline)</label>
          <input className="input" placeholder="your name / team" value={form.operator}
            onChange={upd("operator")} />
        </div>

        <label className="flex items-start gap-3 text-sm bg-ink border border-edge rounded-md p-4">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)}
            className="mt-0.5 accent-accent" />
          <span className="text-slate-300">
            I attest that I <strong>own</strong> or am <strong>contracted to test</strong> this target.
            I understand a login credential is not authorization, and that this tool tests only the
            scoped host, fail-closed.
          </span>
        </label>

        {error && <p className="text-crit text-sm">{error}</p>}

        <button type="submit" className="btn-primary w-full" disabled={loading}>
          {loading ? "Swarm running — mapping, testing, verifying…" : "Run assessment"}
        </button>
        {loading && (
          <p className="text-xs text-info text-center">
            Bounded serverless run (up to ~60s). Deep active campaigns run on the worker tier.
          </p>
        )}
      </form>
    </div>
  );
}
