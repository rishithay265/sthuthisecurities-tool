"""rbac — minimal role-based access control for the control plane (BUILD-PLAN §3.10).

Auth-by-default for the API when STHUTHI_API_KEYS is configured. Keys map to roles;
roles gate capabilities. SSO/SCIM is the enterprise extension point (worker tier);
this is the OSS baseline, and it is wired — not a claim. When no keys are set, the
instance runs in single-operator dev mode (documented), never silently "open" to
the internet beyond the CORS allowlist already enforced.

STHUTHI_API_KEYS format (env): "key1:admin,key2:operator,key3:viewer"
"""
from __future__ import annotations

import os
from typing import Dict, Optional, Tuple

# capability -> roles allowed
_CAPS: Dict[str, set] = {
    "scan": {"admin", "operator"},
    "read": {"admin", "operator", "viewer"},
}


def _load_keys() -> Dict[str, str]:
    raw = os.environ.get("STHUTHI_API_KEYS", "").strip()
    keys: Dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if ":" in pair:
            k, role = pair.split(":", 1)
            keys[k.strip()] = role.strip()
    return keys


def authorize(auth_header: Optional[str], capability: str) -> Tuple[bool, str, str]:
    """Return (allowed, role, reason). When no keys are configured, dev mode grants
    'operator'. Otherwise a valid bearer key with a sufficient role is required."""
    keys = _load_keys()
    if not keys:
        return True, "operator", "dev-mode (no STHUTHI_API_KEYS configured)"
    token = ""
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    role = keys.get(token)
    if not role:
        return False, "", "missing or invalid API key"
    if role not in _CAPS.get(capability, set()):
        return False, role, f"role {role!r} may not {capability}"
    return True, role, "ok"
