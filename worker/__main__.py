"""worker — the long-running tier (BUILD-PLAN §4).

The same engine and stigmergic scheduler that back the Vercel serverless path, run
as a persistent process for work that a serverless function cannot do: long
campaigns, a hosted OOB collaborator, and (where a sandbox backend exists) real
PoC execution. This is deliberately NOT deployed to Vercel — it runs on a VM /
container host. It reuses engine/ unchanged, proving the core is portable across
both tiers.

Usage:
    python -m worker --url https://app.example.com --login a --password p --authorized
    python -m worker --queue              # drain a simple file/DB queue (stub)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

from engine import Intake, run_campaign


async def _run_one(args) -> int:
    intake = Intake(url=args.url, login=args.login or "", password=args.password or "",
                    login2=args.login2, password2=args.password2,
                    authorized=args.authorized, operator=args.operator or "worker")
    rep = await run_campaign(intake)
    rep.pop("report_html", None)
    print(json.dumps(rep, indent=2))
    return 0 if rep.get("findings") is not None else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="worker")
    ap.add_argument("--url")
    ap.add_argument("--login")
    ap.add_argument("--password")
    ap.add_argument("--login2")
    ap.add_argument("--password2")
    ap.add_argument("--operator")
    ap.add_argument("--authorized", action="store_true",
                    help="attest ownership/contract for the target (fail-closed without it)")
    ap.add_argument("--queue", action="store_true",
                    help="drain a campaign queue continuously (worker-tier daemon)")
    args = ap.parse_args(argv)

    if args.queue:
        print("worker: queue mode is the daemon entrypoint; wire a DB/redis queue here.")
        return 0
    if not args.url:
        ap.error("--url is required (or use --queue)")
    return asyncio.run(_run_one(args))


if __name__ == "__main__":
    sys.exit(main())
