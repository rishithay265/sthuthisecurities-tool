"""chains — the exploit-chain & playbook knowledge base.

Ported verbatim from the reference tool (Pentest-Swarm-AI, same build whose
SHA-256 REA confirmed as 45ccf175…dba3). These are the 13 CVE-tied, *safe,
non-weaponized verification* chains and the playbooks. On Vercel they are read-
only intelligence (listed like the reference's `chain list`); the worker tier's
exploit agent consumes them to drive OOB-verified detection — never to deliver a
weaponized payload (fidelity to the reference's "detection + safe verification
only" design, without its defects).
"""
from __future__ import annotations

import os
from functools import lru_cache
from typing import Any, Dict, List

_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def _load_yaml(path: str) -> Dict[str, Any]:
    try:
        import yaml  # lazy; only needed when chains are inspected
    except Exception:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except Exception:
        return {}


@lru_cache(maxsize=1)
def list_chains() -> List[Dict[str, Any]]:
    d = os.path.join(_DATA, "chains")
    out: List[Dict[str, Any]] = []
    if not os.path.isdir(d):
        return out
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".yaml"):
            continue
        c = _load_yaml(os.path.join(d, fn))
        if c:
            out.append({
                "id": c.get("id", fn[:-5]),
                "name": c.get("name"),
                "cves": c.get("cves", []),
                "cvss": c.get("cvss"),
                "severity": c.get("severity"),
                "tags": c.get("tags", []),
                "product": c.get("product"),
            })
    return out


@lru_cache(maxsize=1)
def list_playbooks() -> List[Dict[str, Any]]:
    d = os.path.join(_DATA, "playbooks")
    out: List[Dict[str, Any]] = []
    if not os.path.isdir(d):
        return out
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".yaml"):
            continue
        p = _load_yaml(os.path.join(d, fn))
        if p:
            out.append({
                "id": p.get("id", fn[:-5]),
                "name": p.get("name"),
                "description": p.get("description"),
                "tags": p.get("tags", []),
            })
    return out
