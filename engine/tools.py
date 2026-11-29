"""tools — typed tool adapters (BUILD-PLAN §3.10, closes report S1/S11).

The reference tool executed model-written free-text command strings and allowlisted
only argv[0] (S1), with a bypassable token denylist (S11). Here, every tool is a
typed adapter: parameters are structured and validated, there is no shell, and the
only network path is the scoped client (I1). Ports the reference's in-process
`httpreq` and `jwt` built-ins as pure-Python adapters (no subprocess, Vercel-safe).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .httpclient import Exchange, ScopedClient


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


# --- httpreq adapter (typed scoped request) --------------------------------

@dataclass
class HttpReqParams:
    method: str = "GET"
    url: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None

    def validate(self) -> None:
        if self.method.upper() not in ("GET", "POST", "PUT", "DELETE", "HEAD",
                                        "OPTIONS", "PATCH"):
            raise ValueError(f"method not allowed: {self.method!r}")
        if not self.url.startswith(("http://", "https://")):
            raise ValueError("url must be absolute http(s)")


class HttpReqAdapter:
    name = "httpreq"

    def __init__(self, client: ScopedClient):
        self._client = client

    async def run(self, p: HttpReqParams) -> Exchange:
        p.validate()
        return await self._client.request(
            p.method, p.url, headers=p.headers, cookies=p.cookies, data=p.body)


# --- jwt adapter (decode / forge-none / forge-hmac) ------------------------

@dataclass
class Jwt:
    header: Dict[str, Any]
    payload: Dict[str, Any]
    signature: str
    raw: str


class JwtAdapter:
    """Typed JWT operations (ports the reference `jwt` built-in). Pure stdlib."""
    name = "jwt"

    @staticmethod
    def looks_like_jwt(token: str) -> bool:
        parts = token.split(".")
        return len(parts) == 3 and all(parts[:2])

    def decode(self, token: str) -> Optional[Jwt]:
        try:
            h, p, s = token.split(".")
            return Jwt(json.loads(_b64url_decode(h)), json.loads(_b64url_decode(p)), s, token)
        except Exception:
            return None

    def forge_none(self, jwt: Jwt) -> str:
        """Produce an alg=none token with the same claims — tests CWE-347."""
        header = dict(jwt.header); header["alg"] = "none"
        h = _b64url(json.dumps(header, separators=(",", ":")).encode())
        p = _b64url(json.dumps(jwt.payload, separators=(",", ":")).encode())
        return f"{h}.{p}."

    def forge_hmac(self, jwt: Jwt, key: str, alg: str = "HS256") -> str:
        header = dict(jwt.header); header["alg"] = alg
        h = _b64url(json.dumps(header, separators=(",", ":")).encode())
        p = _b64url(json.dumps(jwt.payload, separators=(",", ":")).encode())
        signing_input = f"{h}.{p}".encode()
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                  "HS512": hashlib.sha512}[alg]
        sig = hmac.new(key.encode(), signing_input, digest).digest()
        return f"{h}.{p}.{_b64url(sig)}"
