import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Sthuthi Securities — AI Pentest Swarm",
  description:
    "Authorized AI agentic swarm cybersecurity assessment with verified findings and senior-grade reports.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-ink text-slate-200 antialiased min-h-screen">
        <header className="border-b border-edge">
          <div className="mx-auto max-w-6xl px-6 py-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="h-8 w-8 rounded bg-accent/20 border border-accent/40 grid place-items-center text-accent font-bold">
                S
              </div>
              <div>
                <div className="font-semibold tracking-tight">Sthuthi Securities</div>
                <div className="text-xs text-info">AI Agentic Pentest Swarm · v0.1</div>
              </div>
            </div>
            <a
              href="/api/health"
              className="text-xs text-info hover:text-accent font-mono"
            >
              status
            </a>
          </div>
        </header>
        <main className="mx-auto max-w-6xl px-6 py-10">{children}</main>
        <footer className="border-t border-edge mt-16">
          <div className="mx-auto max-w-6xl px-6 py-6 text-xs text-info">
            Authorized testing only. A login credential is not authorization — you must own or be
            contracted to test the target. Scope is enforced fail-closed.
          </div>
        </footer>
      </body>
    </html>
  );
}
