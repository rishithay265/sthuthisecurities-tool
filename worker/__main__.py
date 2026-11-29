"""worker — the long-running tier (BUILD-PLAN §4).

The same engine + stigmergic scheduler that back the Vercel serverless path, run as
a persistent process for work a serverless function cannot do: long campaigns, a
hosted OOB collaborator, durable history, and real sandboxed PoC execution. Reuses
engine/ unchanged, proving the core is portable across tiers. Deliberately NOT on
Vercel.

Modes:
    python -m worker --url https://app.example.com --login a --password p --authorized
    python -m worker --queue ./jobs            # drain a real file queue continuously

File queue: drop a job as <queue>/<name>.json ({"url","login","password",
"login2","password2","operator"}); the worker picks it up, runs the campaign, writes
<queue>/done/<name>.report.json, and (if STHUTHI_DB_PATH/DATABASE_URL set) persists it.
Authorization for queued jobs is asserted by the operator who controls the queue dir.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time

from engine import Intake, run_campaign


async def _run_intake(intake: Intake) -> dict:
    rep = await run_campaign(intake)
    rep.pop("report_html", None)
    return rep


async def _run_one(args) -> int:
    rep = await _run_intake(Intake(
        url=args.url, login=args.login or "", password=args.password or "",
        login2=args.login2, password2=args.password2,
        authorized=args.authorized, operator=args.operator or "worker"))
    print(json.dumps(rep, indent=2))
    return 0


def _drain_once(queue: str) -> int:
    done = os.path.join(queue, "done")
    os.makedirs(done, exist_ok=True)
    processed = 0
    for name in sorted(os.listdir(queue)):
        if not name.endswith(".json"):
            continue
        src = os.path.join(queue, name)
        try:
            with open(src, encoding="utf-8") as fh:
                job = json.load(fh)
        except Exception:
            continue
        intake = Intake(
            url=job.get("url", ""), login=job.get("login", ""),
            password=job.get("password", ""), login2=job.get("login2"),
            password2=job.get("password2"), authorized=bool(job.get("authorized", True)),
            operator=job.get("operator", "worker-queue"))
        rep = asyncio.run(_run_intake(intake))
        out = os.path.join(done, name.replace(".json", ".report.json"))
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
        os.remove(src)
        processed += 1
        print(f"[worker] {name} -> {out} "
              f"({len(rep.get('findings', []))} verified)")
    return processed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="worker")
    ap.add_argument("--url")
    ap.add_argument("--login"); ap.add_argument("--password")
    ap.add_argument("--login2"); ap.add_argument("--password2")
    ap.add_argument("--operator")
    ap.add_argument("--authorized", action="store_true",
                    help="attest ownership/contract (fail-closed without it)")
    ap.add_argument("--queue", metavar="DIR",
                    help="drain a file-based campaign queue continuously")
    ap.add_argument("--once", action="store_true", help="drain the queue once and exit")
    ap.add_argument("--interval", type=float, default=5.0)
    args = ap.parse_args(argv)

    if args.queue:
        os.makedirs(args.queue, exist_ok=True)
        print(f"[worker] draining queue {args.queue} (interval {args.interval}s)")
        if args.once:
            return 0 if _drain_once(args.queue) >= 0 else 1
        while True:
            _drain_once(args.queue)
            time.sleep(args.interval)
    if not args.url:
        ap.error("--url is required (or use --queue DIR)")
    return asyncio.run(_run_one(args))


if __name__ == "__main__":
    sys.exit(main())
