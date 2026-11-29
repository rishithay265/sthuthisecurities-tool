"use client";

import React from "react";

const SEV_COLORS: Record<string, string> = {
  Critical: "bg-crit/20 text-crit border border-crit/40",
  High: "bg-high/20 text-high border border-high/40",
  Medium: "bg-med/20 text-med border border-med/40",
  Low: "bg-low/20 text-low border border-low/40",
  Informational: "bg-info/20 text-info border border-info/40",
};

export type ReportData = any;

function Pill({ sev }: { sev: string }) {
  return <span className={`sev-pill ${SEV_COLORS[sev] ?? ""}`}>{sev}</span>;
}

export default function Report({ data }: { data: ReportData }) {
  if (!data) return null;
  const dc = data.document_control ?? {};
  const counts = data.severity_summary ?? {};
  const findings = data.findings ?? [];
  const cov = data.coverage ?? {};

  return (
    <div className="space-y-8">
      {/* Document control */}
      <section className="card p-6">
        <div className="flex items-start justify-between flex-wrap gap-4">
          <div>
            <h1 className="text-2xl font-semibold">Penetration Test Report</h1>
            <p className="text-info text-sm mt-1">{dc.target}</p>
          </div>
          <div className="text-right text-xs text-info font-mono space-y-0.5">
            <div className="text-crit font-bold tracking-widest">{dc.classification}</div>
            <div>run {dc.run_id?.slice(0, 8)}</div>
            <div>authz {dc.authorization_receipt}</div>
            <div>{dc.generated_at}</div>
            <div>
              audit chain:{" "}
              <span className={dc.audit_chain_valid ? "text-accent" : "text-crit"}>
                {dc.audit_chain_valid ? "verified" : "INVALID"}
              </span>
            </div>
          </div>
        </div>
      </section>

      {data.error && (
        <section className="card p-4 border-crit/50">
          <p className="text-crit text-sm font-medium">Assessment could not complete: {data.error}</p>
        </section>
      )}

      {/* Executive summary + severity counts */}
      <section className="card p-6">
        <h2 className="text-lg font-semibold mb-3">Executive Summary</h2>
        <p className="text-sm leading-relaxed text-slate-300">{data.executive_summary}</p>
        <div className="grid grid-cols-5 gap-2 mt-5">
          {["Critical", "High", "Medium", "Low", "Informational"].map((s) => (
            <div key={s} className="card p-3 text-center">
              <div className="text-2xl font-bold">{counts[s] ?? 0}</div>
              <div className="mt-1"><Pill sev={s} /></div>
            </div>
          ))}
        </div>
      </section>

      {/* Scope & coverage */}
      <section className="grid md:grid-cols-2 gap-4">
        <div className="card p-6">
          <h2 className="text-lg font-semibold mb-3">Scope & Authorization</h2>
          <dl className="text-sm space-y-2">
            <Row k="In scope" v={data.scope_and_authorization?.in_scope} />
            <Row k="Authorization" v={data.scope_and_authorization?.authorization} />
            <Row k="Out of scope" v={data.scope_and_authorization?.out_of_scope} />
            <Row k="Limitations" v={data.scope_and_authorization?.limitations} />
          </dl>
        </div>
        <div className="card p-6">
          <h2 className="text-lg font-semibold mb-3">Coverage & Confidence</h2>
          <div className="text-sm space-y-2">
            <Row k="Endpoints mapped" v={String(cov.endpoints_mapped ?? 0)} />
            <Row k="Authenticated" v={cov.authenticated ? "yes" : "no"} />
            <Row k="Confidence" v={cov.confidence} />
            <p className="text-slate-400 pt-2 border-t border-edge">{cov.statement}</p>
          </div>
        </div>
      </section>

      {/* Methodology */}
      <section className="card p-6">
        <h2 className="text-lg font-semibold mb-3">Methodology</h2>
        <p className="text-sm text-slate-300">{data.methodology?.verification_philosophy}</p>
        <div className="flex flex-wrap gap-2 mt-3">
          {(data.methodology?.standards ?? []).map((s: string) => (
            <span key={s} className="text-xs bg-ink border border-edge rounded px-2 py-1 font-mono">
              {s}
            </span>
          ))}
        </div>
      </section>

      {/* Findings */}
      <section className="space-y-4">
        <h2 className="text-lg font-semibold">
          Findings <span className="text-info text-sm">({findings.length} verified)</span>
        </h2>
        {findings.length === 0 && (
          <div className="card p-6 text-sm text-slate-400">
            No externally-verified findings in this bounded assessment. See the coverage
            statement above — this is not an assurance of security.
          </div>
        )}
        {findings.map((f: any) => (
          <article key={f.id} className="card p-6">
            <div className="flex items-start justify-between gap-4 flex-wrap">
              <div>
                <div className="font-mono text-xs text-info">{f.id}</div>
                <h3 className="text-base font-semibold mt-1">{f.title}</h3>
              </div>
              <div className="flex items-center gap-2">
                <Pill sev={f.severity} />
                <span className="text-xs font-mono text-slate-400">CVSS {f.cvss_score}</span>
                <span className="sev-pill bg-accent/20 text-accent border border-accent/40">
                  {f.verdict}
                </span>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 mt-3 text-xs font-mono">
              {[f.cwe, f.owasp, f.wstg].filter(Boolean).map((t: string) => (
                <span key={t} className="bg-ink border border-edge rounded px-2 py-0.5">{t}</span>
              ))}
            </div>
            <p className="text-xs text-info mt-3 font-mono break-all">{f.affected}</p>
            <Field title="Summary" body={f.summary} />
            <Field title="Impact" body={f.impact} />
            <Field title="Remediation" body={f.remediation} />
            {f.cvss_vector && (
              <p className="text-xs font-mono text-slate-500 mt-2">{f.cvss_vector}</p>
            )}
            {f.evidence?.length > 0 && (
              <div className="mt-3 border-t border-edge pt-3">
                <div className="text-xs font-semibold text-info mb-2">Evidence</div>
                {f.evidence.map((e: any) => (
                  <div key={e.id} className="text-xs bg-ink border border-edge rounded p-3 mb-2">
                    <span className="font-mono text-accent">[{e.kind}]</span> {e.summary}
                    {e.data && (
                      <pre className="mt-2 text-slate-500 overflow-x-auto">
                        {JSON.stringify(e.data, null, 2)}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            )}
          </article>
        ))}
      </section>

      {/* Strategic recommendations */}
      {data.strategic_recommendations?.length > 0 && (
        <section className="card p-6">
          <h2 className="text-lg font-semibold mb-3">Strategic Recommendations</h2>
          <ul className="list-disc list-inside text-sm space-y-1 text-slate-300">
            {data.strategic_recommendations.map((r: string, i: number) => <li key={i}>{r}</li>)}
          </ul>
        </section>
      )}

      <div className="no-print flex gap-3">
        <button onClick={() => window.print()} className="btn-primary">
          Export as PDF (print)
        </button>
        <button
          onClick={async () => {
            const { report_html, ...clean } = data;
            const res = await fetch("/api/report_pdf", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(clean),
            });
            if (!res.ok) {
              alert("PDF unavailable on this deployment — use the HTML report (print → PDF).");
              return;
            }
            const blob = await res.blob();
            const a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = `sthuthi-report-${dc.run_id?.slice(0, 8)}.pdf`;
            a.click();
          }}
          className="btn-primary"
        >
          Download PDF
        </button>
        {data.report_html && (
          <button
            onClick={() => {
              const blob = new Blob([data.report_html], { type: "text/html" });
              const a = document.createElement("a");
              a.href = URL.createObjectURL(blob);
              a.download = `sthuthi-report-${dc.run_id?.slice(0, 8)}.html`;
              a.click();
            }}
            className="btn bg-edge text-slate-200 hover:bg-edge/70"
          >
            Download HTML report (print → PDF)
          </button>
        )}
        <button
          onClick={() => {
            const { report_html, ...clean } = data;
            const blob = new Blob([JSON.stringify(clean, null, 2)], { type: "application/json" });
            const a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = `sthuthi-report-${dc.run_id?.slice(0, 8)}.json`;
            a.click();
          }}
          className="btn bg-edge text-slate-200 hover:bg-edge/70"
        >
          Download JSON
        </button>
      </div>
    </div>
  );
}

function Row({ k, v }: { k: string; v?: string }) {
  return (
    <div className="flex gap-2">
      <dt className="text-info w-32 shrink-0">{k}</dt>
      <dd className="text-slate-300">{v}</dd>
    </div>
  );
}

function Field({ title, body }: { title: string; body?: string }) {
  return (
    <div className="mt-3">
      <div className="text-xs font-semibold text-info">{title}</div>
      <p className="text-sm text-slate-300 leading-relaxed">{body}</p>
    </div>
  );
}
