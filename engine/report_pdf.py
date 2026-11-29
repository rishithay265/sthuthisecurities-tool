"""report_pdf — a real, branded PDF deliverable (BUILD-PLAN §4.5).

Renders the structured report to actual PDF bytes with reportlab (pure-Python,
Vercel-compatible — no headless browser). Factual content comes only from the
structured report (I4/I8). If reportlab is not installed, callers fall back to the
server-rendered HTML (also print-to-PDF); this never breaks a campaign.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

_SEV_HEX = {"Critical": "#b00020", "High": "#d9480f", "Medium": "#b08900",
            "Low": "#0b6ba3", "Informational": "#5a6472"}


def available() -> bool:
    try:
        import reportlab  # noqa: F401
        return True
    except Exception:
        return False


def render(rep: Dict[str, Any]) -> Optional[bytes]:
    try:
        from io import BytesIO
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                        Table, TableStyle, HRFlowable)
    except Exception:
        return None

    import html as _html
    dc = rep.get("document_control", {})
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=18 * mm, bottomMargin=18 * mm,
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            title=f"Penetration Test Report — {dc.get('target','')}")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=20, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, spaceBefore=14,
                        textColor=colors.HexColor("#0d9488"))
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9.5, leading=14)
    small = ParagraphStyle("small", parent=body, fontSize=8, textColor=colors.HexColor("#5a6472"))

    def P(t, style=body):
        return Paragraph(_html.escape(str(t if t is not None else "")), style)

    story = [P("Penetration Test Report", h1),
             P(f"{dc.get('target','')} · {dc.get('product','')} v{dc.get('version','')}  ·  "
               f"<b>{dc.get('classification','')}</b>  ·  Run {str(dc.get('run_id',''))[:8]}  ·  "
               f"Authz {dc.get('authorization_receipt','')}  ·  {dc.get('generated_at','')}", small),
             HRFlowable(width="100%", color=colors.HexColor("#0d9488"), thickness=2,
                        spaceBefore=6, spaceAfter=6)]

    story += [P("Executive Summary", h2), P(rep.get("executive_summary", ""))]
    counts = rep.get("severity_summary", {})
    row = [[s, str(counts.get(s, 0))] for s in
           ["Critical", "High", "Medium", "Low", "Informational"]]
    t = Table([["Severity", "Count"]] + row, colWidths=[90 * mm, 30 * mm])
    t.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d7dce3")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f5")),
    ]))
    story += [Spacer(1, 6), t]

    sa = rep.get("scope_and_authorization", {})
    story += [P("Scope &amp; Authorization", h2),
              P(f"<b>In scope:</b> {sa.get('in_scope','')}"),
              P(f"<b>Authorization:</b> {sa.get('authorization','')}"),
              P(f"<b>Out of scope:</b> {sa.get('out_of_scope','')}"),
              P(f"<b>Limitations:</b> {sa.get('limitations','')}")]

    meth = rep.get("methodology", {})
    story += [P("Methodology", h2), P(meth.get("verification_philosophy", "")),
              P("Standards: " + ", ".join(meth.get("standards", [])), small),
              P("Checks: " + ", ".join(meth.get("checks_run", [])), small)]

    cov = rep.get("coverage", {})
    story += [P("Coverage &amp; Confidence", h2), P(cov.get("statement", "")),
              P(f"Endpoints mapped: {cov.get('endpoints_mapped')} · "
                f"authenticated: {cov.get('authenticated')} · confidence: {cov.get('confidence')}", small)]

    story += [P(f"Findings ({len(rep.get('findings', []))} verified)", h2)]
    for f in rep.get("findings", []):
        color = colors.HexColor(_SEV_HEX.get(f.get("severity"), "#5a6472"))
        head = Table([[Paragraph(f"<b>{_html.escape(f.get('id',''))}</b> "
                                 f"{_html.escape(f.get('title',''))}", body),
                       Paragraph(f"<font color='white'><b>{f.get('severity')} · "
                                 f"CVSS {f.get('cvss_score')}</b></font>", small)]],
                     colWidths=[135 * mm, 40 * mm])
        head.setStyle(TableStyle([
            ("BACKGROUND", (1, 0), (1, 0), color),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (1, 0), (1, 0), 6), ("RIGHTPADDING", (1, 0), (1, 0), 6)]))
        story += [Spacer(1, 8), head,
                  P(" · ".join([x for x in [f.get("cwe"), f.get("owasp"),
                                            f.get("wstg")] if x]), small),
                  P(f"<b>Affected:</b> {f.get('affected','')}", small),
                  P(f"<b>Summary.</b> {f.get('summary','')}"),
                  P(f"<b>Impact.</b> {f.get('impact','')}"),
                  P(f"<b>Remediation.</b> {f.get('remediation','')}"),
                  P(f.get("cvss_vector", ""), small)]
        for e in f.get("evidence", []):
            story.append(P(f"<b>Evidence [{_html.escape(e.get('kind',''))}]:</b> "
                           f"{e.get('summary','')}", small))

    recs = rep.get("strategic_recommendations", [])
    if recs:
        story += [P("Strategic Recommendations", h2)]
        story += [P("• " + r) for r in recs]

    story += [Spacer(1, 16),
              HRFlowable(width="100%", color=colors.HexColor("#d7dce3")),
              P("Generated by Sthuthi Securities. Authorized testing only. Findings are "
                "externally verified; absence of a finding reflects the stated scope.", small)]
    doc.build(story)
    return buf.getvalue()
