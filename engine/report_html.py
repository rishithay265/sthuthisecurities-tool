"""report_html — server-rendered, standalone, print-to-PDF report (BUILD-PLAN §4.5).

Turns the structured report dict into a single self-contained HTML document with
inline print CSS, so a security team can save it straight to a branded PDF. Pure
stdlib (no heavy PDF dependency on serverless). Factual content comes only from
the structured report — never model free-text (I4/I8)."""
from __future__ import annotations

import html
from typing import Any, Dict, List

_SEV_COLOR = {"Critical": "#b00020", "High": "#d9480f", "Medium": "#b08900",
              "Low": "#0b6ba3", "Informational": "#5a6472"}


def _esc(x: Any) -> str:
    return html.escape(str(x if x is not None else ""))


def _finding_html(f: Dict[str, Any]) -> str:
    color = _SEV_COLOR.get(f.get("severity", ""), "#5a6472")
    tags = " ".join(f'<span class="tag">{_esc(t)}</span>'
                    for t in [f.get("cwe"), f.get("owasp"), f.get("wstg")] if t)
    ev = ""
    for e in f.get("evidence", []):
        data = _esc(__import__("json").dumps(e.get("data", {}), indent=2))
        ev += (f'<div class="ev"><b>[{_esc(e.get("kind"))}]</b> {_esc(e.get("summary"))}'
               f'<pre>{data}</pre></div>')
    return f"""
    <article class="finding">
      <div class="fhead">
        <div><span class="fid">{_esc(f.get('id'))}</span>
          <h3>{_esc(f.get('title'))}</h3></div>
        <div class="fsev" style="background:{color}">{_esc(f.get('severity'))}
          · CVSS {_esc(f.get('cvss_score'))} · {_esc(f.get('verdict'))}</div>
      </div>
      <div class="tags">{tags}</div>
      <p class="affected">{_esc(f.get('affected'))}</p>
      <p><b>Summary.</b> {_esc(f.get('summary'))}</p>
      <p><b>Impact.</b> {_esc(f.get('impact'))}</p>
      <p><b>Remediation.</b> {_esc(f.get('remediation'))}</p>
      <p class="vector">{_esc(f.get('cvss_vector'))}</p>
      {('<div class="evwrap"><b>Evidence</b>' + ev + '</div>') if ev else ''}
    </article>"""


def render(rep: Dict[str, Any]) -> str:
    dc = rep.get("document_control", {})
    counts = rep.get("severity_summary", {})
    findings: List[Dict[str, Any]] = rep.get("findings", [])
    cov = rep.get("coverage", {})
    sa = rep.get("scope_and_authorization", {})
    meth = rep.get("methodology", {})

    counts_html = " ".join(
        f'<div class="count"><div class="cn" style="color:{_SEV_COLOR.get(s)}">{counts.get(s,0)}</div>'
        f'<div class="cl">{s}</div></div>'
        for s in ["Critical", "High", "Medium", "Low", "Informational"])
    recs = "".join(f"<li>{_esc(r)}</li>" for r in rep.get("strategic_recommendations", []))
    findings_html = "".join(_finding_html(f) for f in findings) or \
        '<p class="none">No externally-verified findings in this assessment. '\
        'See the coverage statement — this is not an assurance of security.</p>'
    standards = " · ".join(_esc(s) for s in meth.get("standards", []))

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Penetration Test Report — {_esc(dc.get('target'))}</title>
<style>
  @page {{ margin: 18mm; }}
  body {{ font: 13px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif; color:#14181f; margin:0; }}
  .wrap {{ max-width: 900px; margin: 0 auto; padding: 28px; }}
  .brand {{ display:flex; justify-content:space-between; border-bottom:3px solid #0d9488; padding-bottom:10px; }}
  .brand h1 {{ margin:0; font-size:22px; }} .muted {{ color:#5a6472; font-size:12px; }}
  .conf {{ color:#b00020; font-weight:700; letter-spacing:2px; }}
  h2 {{ font-size:15px; border-bottom:1px solid #d7dce3; padding-bottom:4px; margin-top:28px; }}
  .counts {{ display:flex; gap:10px; margin:14px 0; }}
  .count {{ flex:1; border:1px solid #d7dce3; border-radius:6px; text-align:center; padding:10px; }}
  .cn {{ font-size:24px; font-weight:700; }} .cl {{ font-size:11px; color:#5a6472; }}
  .finding {{ border:1px solid #d7dce3; border-radius:8px; padding:14px; margin:12px 0; page-break-inside:avoid; }}
  .fhead {{ display:flex; justify-content:space-between; gap:12px; align-items:flex-start; }}
  .fhead h3 {{ margin:2px 0 0; font-size:15px; }}
  .fid {{ font:11px monospace; color:#5a6472; }}
  .fsev {{ color:#fff; font-size:11px; font-weight:700; padding:4px 8px; border-radius:4px; white-space:nowrap; }}
  .tags {{ margin:6px 0; }} .tag {{ font:11px monospace; background:#eef1f5; border:1px solid #d7dce3; border-radius:3px; padding:1px 6px; margin-right:4px; }}
  .affected {{ font:11px monospace; color:#5a6472; word-break:break-all; }}
  .vector {{ font:11px monospace; color:#8691a0; }}
  .evwrap {{ border-top:1px solid #eef1f5; margin-top:8px; padding-top:8px; }}
  .ev {{ background:#f7f9fb; border:1px solid #eef1f5; border-radius:4px; padding:8px; margin:6px 0; font-size:12px; }}
  pre {{ white-space:pre-wrap; font:11px monospace; color:#5a6472; margin:6px 0 0; }}
  dl {{ display:grid; grid-template-columns:150px 1fr; gap:4px 12px; font-size:12.5px; }}
  dt {{ color:#5a6472; }} .none {{ color:#5a6472; }}
  @media print {{ .wrap {{ padding:0; }} }}
</style></head><body><div class="wrap">
  <div class="brand">
    <div><h1>Penetration Test Report</h1>
      <div class="muted">{_esc(dc.get('target'))} · {_esc(dc.get('product'))} v{_esc(dc.get('version'))}</div></div>
    <div class="muted" style="text-align:right">
      <div class="conf">{_esc(dc.get('classification'))}</div>
      <div>Run {_esc(str(dc.get('run_id'))[:8])}</div>
      <div>Authz {_esc(dc.get('authorization_receipt'))}</div>
      <div>{_esc(dc.get('generated_at'))}</div>
      <div>Audit chain: {'verified' if dc.get('audit_chain_valid') else 'INVALID'}</div>
    </div>
  </div>

  <h2>Executive Summary</h2>
  <p>{_esc(rep.get('executive_summary'))}</p>
  <div class="counts">{counts_html}</div>

  <h2>Scope &amp; Authorization</h2>
  <dl>
    <dt>In scope</dt><dd>{_esc(sa.get('in_scope'))}</dd>
    <dt>Authorization</dt><dd>{_esc(sa.get('authorization'))} (terms {_esc(sa.get('terms_version'))})</dd>
    <dt>Out of scope</dt><dd>{_esc(sa.get('out_of_scope'))}</dd>
    <dt>Limitations</dt><dd>{_esc(sa.get('limitations'))}</dd>
  </dl>

  <h2>Methodology</h2>
  <p>{_esc(meth.get('verification_philosophy'))}</p>
  <p class="muted">Standards: {standards}</p>
  <p class="muted">Checks: {_esc(', '.join(meth.get('checks_run', [])))}</p>

  <h2>Coverage &amp; Confidence</h2>
  <p>{_esc(cov.get('statement'))}</p>
  <p class="muted">Endpoints mapped: {_esc(cov.get('endpoints_mapped'))} ·
     authenticated: {_esc(cov.get('authenticated'))} · confidence: {_esc(cov.get('confidence'))}</p>

  <h2>Findings ({len(findings)} verified)</h2>
  {findings_html}

  <h2>Strategic Recommendations</h2>
  <ul>{recs}</ul>

  <p class="muted" style="margin-top:30px; border-top:1px solid #d7dce3; padding-top:10px;">
    Generated by Sthuthi Securities. Authorized testing only. Findings are externally
    verified; absence of a finding reflects the stated scope, not a guarantee of security.</p>
</div></body></html>"""
