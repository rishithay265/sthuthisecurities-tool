// Durable report history on Vercel Blob — NO external database required.
// Uses the official @vercel/blob SDK; the BLOB_READ_WRITE_TOKEN is auto-injected
// by Vercel once a Blob store is linked to the project. Fail-soft: when no store
// is configured, history is simply empty and scans still work.
import { put, list, get } from "@vercel/blob";
import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PREFIX = "reports/";

function configured(): boolean {
  return !!process.env.BLOB_READ_WRITE_TOKEN;
}

// POST: persist a finished report (client sends the JSON from /api/scan).
export async function POST(req: NextRequest) {
  if (!configured()) {
    return NextResponse.json({ ok: false, configured: false });
  }
  let rep: any;
  try {
    rep = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  const runId = rep?.document_control?.run_id;
  if (!runId) {
    return NextResponse.json({ error: "missing run_id" }, { status: 400 });
  }
  // Drop the large embedded HTML before storing; it is regenerable.
  const { report_html, ...clean } = rep;
  try {
    // Private store: reports are sensitive, so blobs require the token to read —
    // never public-by-URL.
    const blob = await put(`${PREFIX}${runId}.json`, JSON.stringify(clean), {
      access: "private",
      addRandomSuffix: false,
      contentType: "application/json",
      allowOverwrite: true,
    });
    return NextResponse.json({ ok: true, runId, pathname: blob.pathname });
  } catch (e: any) {
    return NextResponse.json({ ok: false, error: String(e?.message || e) }, { status: 500 });
  }
}

// GET            -> list saved reports (metadata only; blob URLs stay server-side)
// GET ?id=runId  -> fetch one full report
export async function GET(req: NextRequest) {
  if (!configured()) {
    return NextResponse.json({ configured: false, reports: [] });
  }
  const id = req.nextUrl.searchParams.get("id");
  try {
    if (id) {
      // Server-side private read via the token (no public URL exposed).
      const result = await get(`${PREFIX}${id}.json`, { access: "private" });
      if (!result) {
        return NextResponse.json({ error: "not found" }, { status: 404 });
      }
      const text = await new Response(result.stream).text();
      return new NextResponse(text, {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    const { blobs } = await list({ prefix: PREFIX });
    const reports = blobs
      .map((b) => ({
        runId: b.pathname.replace(PREFIX, "").replace(/\.json$/, ""),
        uploadedAt: b.uploadedAt,
        size: b.size,
      }))
      .sort((a, b) => (a.uploadedAt < b.uploadedAt ? 1 : -1));
    return NextResponse.json({ configured: true, reports });
  } catch (e: any) {
    return NextResponse.json({ configured: true, reports: [], error: String(e?.message || e) });
  }
}
